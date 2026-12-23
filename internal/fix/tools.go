package fix

import (
	"cmp"
	"encoding/json"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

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

// readJSON decodes a file from the folder of the request. A file that is
// missing, too large or broken gives false.
func (r request) readJSON(name string, into any) bool {
	file, err := os.OpenInRoot(r.root, path.Join(path.Dir(r.file), name))
	if err != nil {
		return false
	}
	defer file.Close()
	return json.NewDecoder(io.LimitReader(file, maxFileSize)).Decode(into) == nil
}

// attempt returns the commands of one way to update a package.
type attempt func(request) [][]string

// tool updates one kind of lockfile with its package manager.
type tool struct {
	program string
	// attempts start with the gentlest. Each one is asked to fix what is still
	// vulnerable after the one before it, which can be another version by then.
	attempts []attempt
	// sync rewrites the lockfile after someone edited the manifest.
	sync [][]string
	env  []string
}

// Install scripts stay off: updating a lockfile must not run package code.
var tools = map[string]tool{
	"package-lock.json":   npm,
	"npm-shrinkwrap.json": npm,
	"pnpm-lock.yaml": {
		program:  "pnpm",
		attempts: []attempt{pnpmInRange, pnpmByVersion},
		sync:     [][]string{{"install", "--lockfile-only", "--ignore-scripts", "--no-frozen-lockfile"}},
	},
	"uv.lock": {
		program:  "uv",
		attempts: []attempt{func(r request) [][]string { return [][]string{{"lock", "--upgrade-package", r.name}} }},
		sync:     [][]string{{"lock"}},
	},
	"poetry.lock": {
		program:  "poetry",
		attempts: []attempt{func(r request) [][]string { return [][]string{{"update", "--no-interaction", "--lock", r.name}} }},
		sync:     [][]string{{"lock", "--no-interaction"}},
	},
	"pdm.lock": {
		program:  "pdm",
		attempts: []attempt{func(r request) [][]string { return [][]string{{"update", "--no-sync", r.name}} }},
		sync:     [][]string{{"lock", "--update-reuse"}},
	},
	"go.mod": {
		program:  "go",
		attempts: []attempt{goGet},
		sync:     [][]string{{"mod", "tidy"}},
		env:      []string{"GOFLAGS=-mod=mod", "GOTOOLCHAIN=auto"},
	},
	"Cargo.lock": {
		program:  "cargo",
		attempts: []attempt{cargoInRange, cargoByVersion},
		sync:     [][]string{{"update", "--workspace"}},
	},
	"Gemfile.lock": {
		program:  "bundle",
		attempts: []attempt{func(r request) [][]string { return [][]string{{"lock", "--update", r.name}} }},
		sync:     [][]string{{"lock"}},
	},
	"composer.lock": {
		program: "composer",
		attempts: []attempt{func(r request) [][]string {
			return [][]string{{"update", r.name, "--with-dependencies", "--no-install", "--no-scripts", "--no-plugins", "--no-interaction"}}
		}},
		sync: [][]string{{"update", "--lock", "--no-install", "--no-scripts", "--no-plugins", "--no-interaction"}},
	},
}

func goGet(r request) [][]string {
	to := highest(r.changes) // go.mod has one version of a module
	if r.name == "go" {
		return [][]string{{"get", "toolchain@go" + to}}
	}
	return [][]string{{"get", r.name + "@v" + to}}
}

// Cargo.lock can have several versions of a crate, so the old one is a part of
// its name.
func cargoInRange(r request) [][]string {
	var commands [][]string
	for _, crate := range r.changes {
		commands = append(commands, []string{"update", "--package", crate.String()})
	}
	return commands
}

func cargoByVersion(r request) [][]string {
	var commands [][]string
	for _, crate := range r.changes {
		commands = append(commands, []string{"update", "--package", crate.String(), "--precise", crate.to})
	}
	return commands
}

func pnpmInRange(r request) [][]string {
	return [][]string{pnpmUpdate(r, r.name)}
}

func pnpmByVersion(r request) [][]string {
	to := pnpmVersion(r)
	if to == "" {
		return nil
	}
	return [][]string{pnpmUpdate(r, r.name+"@"+to)}
}

// pnpmUpdate reaches every package of a workspace. Outside of one, --recursive
// would change unrelated projects below, and skip what only dependencies use.
func pnpmUpdate(r request, what string) []string {
	args := []string{"update"}
	if r.has("pnpm-workspace.yaml") {
		args = append(args, "--recursive")
	}
	return append(args, "--lockfile-only", "--ignore-scripts", what)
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
	attempts: []attempt{npmUpdate, npmInstall},
	sync:     [][]string{append([]string{"install"}, npmFlags...)},
}

var npmFlags = []string{"--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"}

func npmUpdate(r request) [][]string {
	return [][]string{append([]string{"update", r.name}, npmFlags...)}
}

// npmInstall changes what package.json asks for. The new version follows from
// the one that the project itself uses, not from one that another package brings.
func npmInstall(r request) [][]string {
	requirement, direct := npmRequirement(r)
	to := r.fix(npmVersion(r))
	if !direct || to == "" {
		return nil
	}
	install := append([]string{"install", r.name + "@" + to}, npmFlags...)
	switch { // keep the range as wide as it is, npm would write ^
	case exactVersion.MatchString(requirement):
		install = append(install, "--save-exact")
	case strings.HasPrefix(requirement, "~"):
		install = append(install, "--save-prefix=~")
	}
	return [][]string{install}
}

var exactVersion = regexp.MustCompile(`^=?v?\d+\.\d+\.\d+[^\s|]*$`)

// npmVersion returns the version that the project itself uses.
func npmVersion(r request) string {
	type versions map[string]struct{ Version string }
	var lock struct {
		Packages     versions
		Dependencies versions // the only list before npm 7
	}
	if !r.readJSON(path.Base(r.file), &lock) {
		return ""
	}
	if own, found := lock.Packages["node_modules/"+r.name]; found {
		return own.Version
	}
	return lock.Dependencies[r.name].Version
}

// npmRequirement returns how package.json asks for the package, and whether it
// does so at all.
func npmRequirement(r request) (string, bool) {
	var manifest struct {
		Dependencies, DevDependencies, OptionalDependencies map[string]string
	}
	if !r.readJSON("package.json", &manifest) {
		return "", false
	}
	for _, group := range []map[string]string{manifest.Dependencies, manifest.DevDependencies, manifest.OptionalDependencies} {
		if requirement, ok := group[r.name]; ok {
			return requirement, true
		}
	}
	return "", false
}

func toolFor(file string) (tool, bool) {
	known, ok := tools[path.Base(file)]
	return known, ok
}
