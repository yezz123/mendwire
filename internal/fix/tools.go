package fix

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/mod/modfile"

	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/scan"
	"github.com/yezz123/mendwire/internal/version"
)

// maxFileSize is the same as for the scan.
const maxFileSize = 64 << 20

// request is the update of one file.
type request struct {
	root    string // the project on disk
	file    string // relative to root
	name    string
	changes []change
	inUse   []string // every version of the package in the file
}

// change is a vulnerable version in a file, and the lowest one that fixes it.
// Each version has its own, because the fix of another one can be a new major
// version.
type change struct {
	model.Component
	to string
}

// newRequest asks for the changes that a scan still calls for.
func newRequest(dir string, plan Plan, file string, now scan.Result) request {
	wanted := request{root: dir, file: file, name: plan.Name, inUse: plan.inUse(now, file)}
	for _, finding := range stillThere(plan, now) {
		if finding.Component.Path != file || finding.FixedVersion == "" {
			continue
		}
		i := slices.IndexFunc(wanted.changes, func(known change) bool { return known.Component == finding.Component })
		if i < 0 {
			wanted.changes = append(wanted.changes, change{finding.Component, finding.FixedVersion})
		} else if version.Compare(finding.FixedVersion, wanted.changes[i].to) > 0 {
			wanted.changes[i].to = finding.FixedVersion
		}
	}
	return wanted
}

// fix returns what a version has to become, or "" when it can stay.
func (r request) fix(from string) string {
	for _, change := range r.changes {
		if change.Version == from {
			return change.to
		}
	}
	return ""
}

// highest returns the version that fixes all of them.
func highest(changes []change) string {
	return slices.MaxFunc(changes, func(a, b change) int { return version.Compare(a.to, b.to) }).to
}

// folder returns where the file is on disk.
func (r request) folder() string {
	return filepath.Join(r.root, filepath.FromSlash(path.Dir(r.file)))
}

// has reports whether another file exists next to this one.
func (r request) has(file string) bool {
	_, err := os.Stat(filepath.Join(r.folder(), file))
	return err == nil
}

// nearest returns the closest folder with a file, from this one upwards. It can
// be outside of the project, because package managers look there as well.
func (r request) nearest(file string) string {
	folder, err := filepath.Abs(r.folder())
	for err == nil {
		if _, err := os.Stat(filepath.Join(folder, file)); err == nil {
			return folder
		}
		above := filepath.Dir(folder)
		if above == folder {
			break
		}
		folder = above
	}
	return ""
}

// readJSON decodes a file from the folder of the request. A file that is
// missing, too large or broken gives false.
func (r request) readJSON(name string, into any) bool {
	return json.Unmarshal(readFile(r.root, path.Join(path.Dir(r.file), name)), into) == nil
}

// readFile returns nothing for a file that is missing or too large, or that
// links to a place outside of the folder.
func readFile(folder, name string) []byte {
	file, err := os.OpenInRoot(folder, name)
	if err != nil {
		return nil
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxFileSize+1))
	if err != nil || len(data) > maxFileSize {
		return nil
	}
	return data
}

// step returns the arguments of the commands that answer a request, or the
// reason why there are none.
type step func(request) ([][]string, error)

// always is a step that does not depend on the request.
func always(args ...string) step {
	return func(request) ([][]string, error) { return [][]string{args}, nil }
}

// named is a step that ends with the name of the package.
func named(args ...string) step {
	return func(r request) ([][]string, error) { return [][]string{append(slices.Clone(args), r.name)}, nil }
}

// tool updates one kind of lockfile with its package manager.
type tool struct {
	program string
	// attempts start with the gentlest. Each one is asked to fix what is still
	// vulnerable after the one before it, which can be another version by then.
	attempts []step
	// finish cleans up after an update that worked.
	finish step
	// sync rewrites the lockfile after someone edited the manifest.
	sync step
	env  []string
}

// Install scripts stay off: updating a lockfile must not run package code.
var tools = map[string]tool{
	"package-lock.json":   npm,
	"npm-shrinkwrap.json": npm,
	"pnpm-lock.yaml": {
		program:  "pnpm",
		attempts: []step{pnpmInRange, pnpmByVersion},
		sync:     pnpmSync,
	},
	"uv.lock": {
		program:  "uv",
		attempts: []step{named("lock", "--upgrade-package")},
		sync:     always("lock"),
	},
	"poetry.lock": {
		program:  "poetry",
		attempts: []step{named("update", "--no-interaction", "--lock")},
		sync:     always("lock", "--no-interaction"),
	},
	"pdm.lock": {
		program:  "pdm",
		attempts: []step{named("update", "--no-sync")},
		sync:     always("lock", "--update-reuse"),
	},
	"go.mod": {
		program:  "go",
		attempts: []step{goGet},
		finish:   goTidy,
		sync:     goTidy,
		env:      []string{"GOFLAGS=-mod=mod", "GOTOOLCHAIN=auto"},
	},
	"Cargo.lock": {
		program:  "cargo",
		attempts: []step{cargoInRange, cargoByVersion},
		sync:     always("update", "--workspace"),
	},
	"Gemfile.lock": {
		program:  "bundle",
		attempts: []step{named("lock", "--update")},
		sync:     always("lock"),
	},
	"composer.lock": {
		program:  "composer",
		attempts: []step{composerUpdate},
		sync:     always("update", "--lock", "--no-install", "--no-scripts", "--no-plugins", "--no-interaction"),
	},
}

func composerUpdate(r request) ([][]string, error) {
	return [][]string{{"update", r.name, "--with-dependencies", "--no-install", "--no-scripts", "--no-plugins", "--no-interaction"}}, nil
}

func goGet(r request) ([][]string, error) {
	to := highest(r.changes) // go.mod has one version of a module
	switch {
	case r.name == "go":
		return [][]string{{"get", "toolchain@go" + to}}, nil
	case isReplaced(r):
		return nil, fmt.Errorf("%s: a replace line sets the version of %s, and Mendwire does not change replace lines", r.file, r.name)
	}
	return [][]string{{"get", r.name + "@v" + to}}, nil
}

// isReplaced reports whether a vulnerable version comes from a replace line, so
// that go get cannot change it. A line for just one version of the same module
// is no obstacle: it no longer applies after the update.
func isReplaced(r request) bool {
	mod, err := modfile.Parse(r.file, readFile(r.root, r.file), nil)
	if err != nil {
		return false // go can explain that better
	}
	return slices.ContainsFunc(mod.Replace, func(line *modfile.Replace) bool {
		oneVersion := line.Old.Path == r.name && line.Old.Version != ""
		return line.New.Path == r.name && r.fix(strings.TrimPrefix(line.New.Version, "v")) != "" && !oneVersion
	})
}

// goTidy also brings a vendor folder in line, or go refuses to build. That of a
// workspace is next to go.work.
func goTidy(r request) ([][]string, error) {
	commands := [][]string{{"mod", "tidy"}}
	const vendored = "vendor/modules.txt"
	switch {
	case bytes.HasPrefix(readFile(r.nearest("go.work"), vendored), []byte("## workspace")):
		commands = append(commands, []string{"work", "vendor"})
	case r.has(vendored):
		commands = append(commands, []string{"mod", "vendor"})
	}
	return commands, nil
}

// Cargo.lock can have several versions of a crate, so the old one is a part of
// its name.
func cargoInRange(r request) ([][]string, error) {
	var commands [][]string
	for _, crate := range r.changes {
		commands = append(commands, []string{"update", "--package", crate.String()})
	}
	return commands, nil
}

func cargoByVersion(r request) ([][]string, error) {
	var commands [][]string
	for _, crate := range r.changes {
		commands = append(commands, []string{"update", "--package", crate.String(), "--precise", crate.to})
	}
	return commands, nil
}

func pnpmInRange(r request) ([][]string, error) {
	return [][]string{pnpmUpdate(r, r.name)}, nil
}

func pnpmByVersion(r request) ([][]string, error) {
	to := pnpmVersion(r)
	if to == "" {
		return nil, fmt.Errorf("%s: %s is in use as %s, and pnpm can only set the same version for all of them", r.file, r.name, strings.Join(r.inUse, " and "))
	}
	return [][]string{pnpmUpdate(r, r.name+"@"+to)}, nil
}

func pnpmUpdate(r request, what string) []string {
	return slices.Concat([]string{"update"}, pnpmScope(r), []string{"--lockfile-only", "--ignore-scripts", what})
}

func pnpmSync(r request) ([][]string, error) {
	return [][]string{slices.Concat([]string{"install"}, pnpmScope(r), []string{"--lockfile-only", "--ignore-scripts", "--no-frozen-lockfile"})}, nil
}

// ownLockfiles is the setting of a workspace where every package has a lockfile
// of its own, as it is in pnpm-workspace.yaml and in .npmrc.
var ownLockfiles = regexp.MustCompile(`(?m)^\s*(sharedWorkspaceLockfile\s*:|shared-workspace-lockfile\s*=)\s*false\b`)

// pnpmScope tells pnpm which packages the lockfile is for. It would skip some
// of a workspace, and change a workspace that the project only lies in. Outside
// of a workspace, --recursive would change unrelated projects below.
func pnpmScope(r request) []string {
	const settings = "pnpm-workspace.yaml"
	workspace := r.nearest(settings)
	switch {
	case r.has(settings):
		return []string{"--recursive"}
	case workspace == "", ownLockfiles.Match(readFile(workspace, settings)), ownLockfiles.Match(readFile(workspace, ".npmrc")):
		return nil
	}
	return []string{"--ignore-workspace"}
}

// pnpmVersion returns the version to ask for by name, or "" for none. Every
// package of a workspace that names this one gets it. So it has to be new enough
// for all of them, and no version is right for several release lines.
func pnpmVersion(r request) string {
	var wanted []string
	for _, used := range r.inUse {
		wanted = append(wanted, cmp.Or(r.fix(used), used))
	}
	if len(wanted) == 0 || slices.ContainsFunc(wanted, func(other string) bool { return !compatible(other, wanted[0]) }) {
		return ""
	}
	return slices.MaxFunc(wanted, version.Compare)
}

// compatible reports whether a range such as ^1.0.0 can allow both versions.
// Below 1.0, every minor version is a release line of its own.
func compatible(a, b string) bool {
	if version.Major(a) == "0" {
		return version.SameLine(a, b, 2)
	}
	return version.Major(a) == version.Major(b)
}

var npm = tool{
	program:  "npm",
	attempts: []step{npmUpdate, npmInstall},
	sync:     always(append([]string{"install"}, npmFlags...)...),
}

var npmFlags = []string{"--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"}

func npmUpdate(r request) ([][]string, error) {
	return [][]string{append([]string{"update", r.name}, npmFlags...)}, nil
}

// npmInstall changes what the project and its workspaces ask for. Each new
// version follows from the one that this package.json gets now, not from one
// that another package brings along.
func npmInstall(r request) ([][]string, error) {
	var lock npmLockfile
	if !r.readJSON(path.Base(r.file), &lock) {
		return nil, nil
	}
	var commands [][]string
	for _, folder := range lock.manifests() {
		var manifest npmManifest
		if !r.readJSON(path.Join(folder, "package.json"), &manifest) {
			continue
		}
		requirement, direct := manifest.requirement(r.name)
		to := r.fix(lock.version(folder, r.name))
		if !direct || to == "" {
			continue
		}
		install := append([]string{"install", r.name + "@" + to}, npmFlags...)
		if folder != "" { // as a folder, it would also mean the workspaces right below it
			install = append(install, "--workspace="+cmp.Or(manifest.Name, folder))
		}
		commands = append(commands, append(install, npmRange(requirement)...))
	}
	return commands, nil
}

var exactVersion = regexp.MustCompile(`^=?v?\d+\.\d+\.\d+[^\s|]*$`)

// npmRange keeps a range as wide as it is. npm would always write ^.
func npmRange(requirement string) []string {
	switch {
	case exactVersion.MatchString(requirement):
		return []string{"--save-exact"}
	case strings.HasPrefix(requirement, "~"):
		return []string{"--save-prefix=~"}
	}
	return nil
}

// npmLockfile is the part of an npm lockfile that says who uses which version.
type npmLockfile struct {
	// Packages has a folder for everything: "" for the project, "packages/web"
	// for a workspace and "node_modules/ui" for an installed package.
	Packages map[string]struct {
		Version    string
		Workspaces any
	}
	// Dependencies is the only list before npm 7.
	Dependencies map[string]struct{ Version string }
}

// manifests lists the folders of the project and its workspaces.
func (l npmLockfile) manifests() []string {
	folders := []string{""}
	if l.Packages[""].Workspaces == nil {
		return folders // npm cannot change the other folders, they are only linked
	}
	for _, folder := range slices.Sorted(maps.Keys(l.Packages)) {
		if folder != "" && !strings.Contains("/"+folder, "/node_modules/") {
			folders = append(folders, folder)
		}
	}
	return folders
}

// version returns the version of a package that a folder gets, which is the
// nearest one above it.
func (l npmLockfile) version(folder, name string) string {
	for {
		if used, found := l.Packages[path.Join(folder, "node_modules", name)]; found {
			return used.Version
		}
		above := path.Dir(folder)
		if above == folder {
			return l.Dependencies[name].Version
		}
		folder = above
	}
}

// npmManifest is the part of a package.json that says what it asks for.
type npmManifest struct {
	Name                                                string
	Dependencies, DevDependencies, OptionalDependencies map[string]string
}

func (m npmManifest) requirement(name string) (string, bool) {
	for _, group := range []map[string]string{m.Dependencies, m.DevDependencies, m.OptionalDependencies} {
		if requirement, ok := group[name]; ok {
			return requirement, true
		}
	}
	return "", false
}

func toolFor(file string) (tool, bool) {
	known, ok := tools[path.Base(file)]
	return known, ok
}
