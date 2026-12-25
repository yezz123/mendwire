package internal_test

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The layers are the table in docs/architecture.md, so the page is always right.
func TestPackagesKeepToTheirLayers(t *testing.T) {
	t.Parallel()
	layers := readLayers(t)
	used := map[string][]string{}
	for _, name := range packages(t) {
		used[name] = imports(t, name)
		if layers[name] == 0 {
			t.Errorf("%s is missing in the table of docs/architecture.md", name)
		}
		for _, other := range used[name] {
			if layers[other] > 0 && layers[other] < layers[name] {
				t.Errorf("%s uses %s, which is in a higher layer", name, other)
			}
		}
	}
	for name := range layers {
		if _, exists := used[name]; !exists {
			t.Errorf("docs/architecture.md names %s, which does not exist", name)
		}
	}
	// A page in a browser must have no way to the agents, and what steers them no way
	// to a browser.
	if slices.Contains(used["dashboard"], "steer") {
		t.Error("dashboard uses steer, but may not steer the agents")
	}
	if others := used["steer"]; !slices.Equal(others, []string{"redact"}) {
		t.Errorf("steer uses %q, but may only hide credentials", others)
	}
	// They can write to GitHub, so they must not run what comes from a project.
	for _, name := range []string{"publish", "tracker"} {
		for _, other := range []string{"pipeline", "agent", "trial", "eval"} {
			if slices.Contains(used[name], other) {
				t.Errorf("%s uses %s, but may not run code of a project", name, other)
			}
		}
	}
}

var layerRow = regexp.MustCompile("^\\| (?:(\\w+) )?\\| (`[^|]+`) \\|")

// readLayers returns the layer of each package. The highest one is 1.
func readLayers(t *testing.T) map[string]int {
	t.Helper()
	page, err := os.ReadFile("../docs/architecture.md")
	if err != nil {
		t.Fatal(err)
	}
	_, table, _ := strings.Cut(string(page), "| Layer | Package | Does |\n")
	table, _, _ = strings.Cut(table, "\n\n")
	layers, layer := map[string]int{}, 0
	for line := range strings.Lines(table) {
		row := layerRow.FindStringSubmatch(line)
		if row == nil {
			continue
		}
		if row[1] != "" {
			layer++
		}
		for name := range strings.SplitSeq(row[2], ", ") {
			layers[strings.Trim(name, "`")] = layer
		}
	}
	return layers
}

// packages leaves out those that only help tests, such as githubtest.
func packages(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		if entry.IsDir() && !strings.HasSuffix(entry.Name(), "test") {
			names = append(names, entry.Name())
		}
	}
	return names
}

// imports returns the packages of this project that a package uses.
func imports(t *testing.T, name string) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(name, "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	var used []string
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, spec := range file.Imports {
			if other, ok := strings.CutPrefix(strings.Trim(spec.Path.Value, `"`), "github.com/yezz123/mendwire/internal/"); ok {
				used = append(used, other)
			}
		}
	}
	slices.Sort(used)
	return slices.Compact(used)
}
