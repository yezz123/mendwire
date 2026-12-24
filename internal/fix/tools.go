package fix

import (
	"path"
	"slices"
)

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
	// sync brings the lockfile in line with a manifest that someone edited. The
	// next one has a turn when the one before it fails.
	sync []step
	// env returns the variables for a command.
	env func(args []string) []string
}

// Install scripts stay off: updating a lockfile must not run package code.
var tools = map[string]tool{
	"package-lock.json":   npm,
	"npm-shrinkwrap.json": npm,
	"pnpm-lock.yaml": {
		program:  "pnpm",
		attempts: []step{pnpmInRange, pnpmByVersion},
		sync:     []step{pnpmSync},
	},
	"uv.lock": {
		program:  "uv",
		attempts: []step{named("lock", "--upgrade-package")},
		sync:     []step{always("lock")},
	},
	"poetry.lock": {
		program:  "poetry",
		attempts: []step{poetryUpdate},
		sync:     []step{poetryUpdate}, // Poetry 1 would update every package with "poetry lock"
	},
	"pdm.lock": {
		program:  "pdm",
		attempts: []step{named("update", "--no-sync")},
		sync:     []step{always("lock", "--update-reuse")},
	},
	"go.mod": {
		program:  "go",
		attempts: []step{goGet},
		finish:   goTidy,
		sync:     []step{goTidy},
		env:      goSettings,
	},
	"Cargo.lock": {
		program:  "cargo",
		attempts: []step{cargoInRange, cargoByVersion},
		sync:     []step{always("update", "--workspace")},
	},
	"Gemfile.lock": {
		program:  "bundle",
		attempts: []step{named("lock", "--update")},
		sync:     []step{always("lock")},
	},
	"composer.lock": {
		program:  "composer",
		attempts: []step{composerUpdate},
		sync:     []step{composerUpdate, composerSync},
	},
}

func toolFor(file string) (tool, bool) {
	known, ok := tools[path.Base(file)]
	return known, ok
}

var poetryUpdate = named("update", "--no-interaction", "--lock")

var composerFlags = []string{"--no-install", "--no-scripts", "--no-plugins", "--no-interaction"}

func composerUpdate(r request) ([][]string, error) {
	return [][]string{append([]string{"update", r.name, "--with-dependencies"}, composerFlags...)}, nil
}

// composerSync also finds a version for the other packages that composer.json
// asks for in a new way. "composer update --lock" would only say that the
// lockfile fits, and leave the old versions in it.
func composerSync(request) ([][]string, error) {
	return [][]string{append([]string{"update", "--minimal-changes"}, composerFlags...)}, nil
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
