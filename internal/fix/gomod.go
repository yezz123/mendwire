package fix

import (
	"bytes"
	"fmt"
	"slices"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
)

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

// isReplaced reports whether a replace line sets a vulnerable version, so that go
// get cannot change it. A line for just one version of the same module is no
// obstacle: it no longer applies after the update.
func isReplaced(r request) bool {
	mod, err := modfile.Parse(r.file, readFile(r.root, r.file), nil)
	if err != nil {
		return false // go can explain that better
	}
	forEveryVersion := func(line *modfile.Replace) bool { return line.Old == module.Version{Path: r.name} }
	forAnotherModule := func(line *modfile.Require) bool {
		return line.Mod.Path != r.name && slices.ContainsFunc(r.changes, func(c change) bool { return c.Line == line.Syntax.Start.Line })
	}
	return slices.ContainsFunc(mod.Replace, forEveryVersion) || slices.ContainsFunc(mod.Require, forAnotherModule)
}

// goTidy also brings vendor folders in line, or go refuses to build. A module can
// have its own, and a workspace can have one next to go.work.
func goTidy(r request) ([][]string, error) {
	const vendored = "vendor/modules.txt"
	ofWorkspace := func(folder string) bool {
		return bytes.HasPrefix(readFile(folder, vendored), []byte("## workspace"))
	}
	commands := [][]string{{"mod", "tidy"}}
	if r.has(vendored) && !ofWorkspace(r.folder()) {
		commands = append(commands, []string{"mod", "vendor"})
	}
	if ofWorkspace(r.nearest("go.work")) {
		commands = append(commands, []string{"work", "vendor"})
	}
	return commands, nil
}

// goSettings turns a workspace off for all but go work. The other commands are
// for one module, and go mod vendor refuses to run in a workspace.
func goSettings(args []string) []string {
	settings := []string{"GOFLAGS=-mod=mod", "GOTOOLCHAIN=auto"}
	if args[0] != "work" {
		settings = append(settings, "GOWORK=off")
	}
	return settings
}
