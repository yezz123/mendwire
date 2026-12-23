package fix

import (
	"encoding/json"
	"os"
	"path"
	"path/filepath"
	"regexp"

	"github.com/yezz123/mendwire/internal/execx"
)

// request is what a package manager needs to know about one update.
type request struct {
	root string // the project on disk
	dir  string // the directory of the lockfile, relative to root
	name string
	to   string
	from []string // the vulnerable versions
}

// has reports whether a file exists next to the lockfile.
func (r request) has(file string) bool {
	_, err := os.Stat(filepath.Join(r.root, filepath.FromSlash(r.dir), file))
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
			return [][]string{pnpmUpdate(r, r.name), pnpmUpdate(r, r.name+"@"+r.to)}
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
			if r.name == "go" {
				return [][]string{{"get", "toolchain@go" + r.to}}
			}
			return [][]string{{"get", r.name + "@v" + r.to}}
		},
		sync: [][]string{{"mod", "tidy"}},
		env:  []string{"GOFLAGS=-mod=mod", "GOTOOLCHAIN=auto"},
	},
	"Cargo.lock": {
		program: "cargo",
		update: func(r request) [][]string {
			var steps [][]string
			for _, from := range r.from {
				steps = append(steps, []string{"update", "--package", r.name + "@" + from})
			}
			for _, from := range r.from {
				steps = append(steps, []string{"update", "--package", r.name + "@" + from, "--precise", r.to})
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
		if requirement, direct := npmRequirement(filepath.Join(r.root, r.dir, "package.json"), r.name); direct {
			install := append([]string{"install", r.name + "@" + r.to}, quiet...)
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

// commands turns argument lists into commands that run in the target's folder.
func (t tool) commands(root string, target Target, arguments [][]string) []execx.Command {
	var commands []execx.Command
	for _, args := range arguments {
		commands = append(commands, execx.Command{
			Dir: filepath.Join(root, filepath.FromSlash(target.dir())), Name: t.program, Args: args, Env: t.env,
		})
	}
	return commands
}

func toolFor(file string) (tool, bool) {
	known, ok := tools[path.Base(file)]
	return known, ok
}
