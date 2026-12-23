package fix

import (
	"bytes"
	"fmt"
	"slices"
	"strings"

	"golang.org/x/mod/modfile"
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
