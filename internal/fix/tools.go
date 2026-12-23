package fix

import (
	"encoding/json"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"

	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/scan"
	"github.com/yezz123/mendwire/internal/version"
)

// request is the update of one file.
type request struct {
	root    string // the project on disk
	file    string // relative to root
	name    string
	changes []change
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
	wanted := request{root: dir, file: file, name: plan.Name}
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

// tool updates one kind of lockfile with its package manager.
type tool struct {
	program string
	// update lists the ways to update a package, gentlest first. Each is tried
	// only when the previous one left the package vulnerable.
	update func(request) [][]string
	// sync rewrites the lockfile after someone edited the manifest.
	sync [][]string
	env  []string
}

// Install scripts stay off: updating a lockfile must not run package code.
var tools = map[string]tool{
	"package-lock.json":   npm,
	"npm-shrinkwrap.json": npm,
	"pnpm-lock.yaml": {
		program: "pnpm",
		update: func(r request) [][]string {
			return [][]string{pnpmUpdate(r, r.name), pnpmUpdate(r, r.name+"@"+highest(r.changes))}
		},
		sync: [][]string{{"install", "--lockfile-only", "--ignore-scripts", "--no-frozen-lockfile"}},
	},
	"uv.lock": {
		program: "uv",
		update:  func(r request) [][]string { return [][]string{{"lock", "--upgrade-package", r.name}} },
		sync:    [][]string{{"lock"}},
	},
	"poetry.lock": {
		program: "poetry",
		update:  func(r request) [][]string { return [][]string{{"update", "--no-interaction", "--lock", r.name}} },
		sync:    [][]string{{"lock", "--no-interaction"}},
	},
	"pdm.lock": {
		program: "pdm",
		update:  func(r request) [][]string { return [][]string{{"update", "--no-sync", r.name}} },
		sync:    [][]string{{"lock", "--update-reuse"}},
	},
	"go.mod": {
		program: "go",
		update: func(r request) [][]string {
			to := highest(r.changes) // go.mod has one version of a module
			if r.name == "go" {
				return [][]string{{"get", "toolchain@go" + to}}
			}
			return [][]string{{"get", r.name + "@v" + to}}
		},
		sync: [][]string{{"mod", "tidy"}},
		env:  []string{"GOFLAGS=-mod=mod", "GOTOOLCHAIN=auto"},
	},
	"Cargo.lock": {
		program: "cargo",
		update: func(r request) [][]string {
			var steps [][]string
			for _, crate := range r.changes {
				steps = append(steps, []string{"update", "--package", crate.String()})
			}
			for _, crate := range r.changes {
				steps = append(steps, []string{"update", "--package", crate.String(), "--precise", crate.to})
			}
			return steps
		},
		sync: [][]string{{"update", "--workspace"}},
	},
	"Gemfile.lock": {
		program: "bundle",
		update:  func(r request) [][]string { return [][]string{{"lock", "--update", r.name}} },
		sync:    [][]string{{"lock"}},
	},
	"composer.lock": {
		program: "composer",
		update: func(r request) [][]string {
			return [][]string{{"update", r.name, "--with-dependencies", "--no-install", "--no-scripts", "--no-plugins", "--no-interaction"}}
		},
		sync: [][]string{{"update", "--lock", "--no-install", "--no-scripts", "--no-plugins", "--no-interaction"}},
	},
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

var npm = tool{
	program: "npm",
	update: func(r request) [][]string {
		quiet := []string{"--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"}
		steps := [][]string{append([]string{"update", r.name}, quiet...)}
		if requirement, direct := npmRequirement(filepath.Join(r.folder(), "package.json"), r.name); direct {
			install := append([]string{"install", r.name + "@" + highest(r.changes)}, quiet...)
			if exactVersion.MatchString(requirement) {
				install = append(install, "--save-exact")
			}
			steps = append(steps, install)
		}
		return steps
	},
	sync: [][]string{{"install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"}},
}

var exactVersion = regexp.MustCompile(`^=?v?\d+\.\d+\.\d+[^\s|]*$`)

// npmRequirement returns how package.json asks for a package, and whether it
// does so at all.
func npmRequirement(file, name string) (string, bool) {
	data, err := os.ReadFile(file)
	if err != nil {
		return "", false
	}
	var manifest struct {
		Dependencies, DevDependencies, OptionalDependencies map[string]string
	}
	if json.Unmarshal(data, &manifest) != nil {
		return "", false
	}
	for _, group := range []map[string]string{manifest.Dependencies, manifest.DevDependencies, manifest.OptionalDependencies} {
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
