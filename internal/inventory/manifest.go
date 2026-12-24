package inventory

import (
	"fmt"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/model"
)

// manifest describes a file in which people ask for packages.
type manifest struct {
	lockfiles []string       // each of them pins the packages
	tables    []string       // paths of what lists the packages, with "*" for any name
	text      *regexp.Regexp // matches a list of packages in a file that is not read as data
	platform  *regexp.Regexp // stands among the packages, but is none
}

// setuptools is what setup.py and setup.cfg have in common. Their projects often
// pin the packages in a requirements.txt.
var setuptools = manifest{
	lockfiles: []string{"uv.lock", "poetry.lock", "pdm.lock", "requirements.txt"},
	text:      regexp.MustCompile(`(?m)^[^#\n]*\b(?:(?:install|setup)_requires|(?:extras|tests)_require)(?:\]|\s*=\s*(?:[^\s\[{]|[\[{]\s*[^\s\]}]))`),
}

var manifests = map[string]manifest{
	"package.json": {
		lockfiles: []string{"package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock"},
		tables:    []string{"dependencies", "devDependencies", "optionalDependencies", "peerDependencies"},
	},
	"pyproject.toml": {
		lockfiles: []string{"uv.lock", "poetry.lock", "pdm.lock"},
		tables: []string{
			"project.dependencies", "project.optional-dependencies.*", "dependency-groups.*", "tool.uv.dev-dependencies", "tool.pdm.dev-dependencies.*",
			"tool.poetry.dependencies", "tool.poetry.dev-dependencies", "tool.poetry.group.*.dependencies",
		},
		platform: regexp.MustCompile(`^python$`),
	},
	"Cargo.toml": {
		lockfiles: []string{"Cargo.lock"},
		tables: []string{
			"dependencies", "dev-dependencies", "build-dependencies",
			"target.*.dependencies", "target.*.dev-dependencies", "target.*.build-dependencies",
		},
	},
	"composer.json": {
		lockfiles: []string{"composer.lock"},
		tables:    []string{"require", "require-dev"},
		platform:  regexp.MustCompile(`^[^/]+$`), // php and its extensions; the name of a package has a "/"
	},
	"setup.py":  setuptools,
	"setup.cfg": setuptools,
	"Gemfile":   {lockfiles: []string{"Gemfile.lock"}},
	"Pipfile":   {lockfiles: []string{"Pipfile.lock"}},
}

// reportUnlocked adds a notice for each manifest whose packages no other file
// pins.
func (r *Result) reportUnlocked(root *os.Root, names []string, present map[string]bool) {
	for _, name := range names {
		if hasLockfile(name, present) || isCompiled(root, name, r.Files) || !asksForPackages(root, name) {
			continue
		}
		r.Notices = append(r.Notices, model.Notice{
			Title:  "Dependencies are not locked",
			Detail: fmt.Sprintf("%s has no lockfile, so its dependencies were not checked.", name),
			Path:   name,
		})
	}
}

func hasLockfile(name string, present map[string]bool) bool {
	lockfiles := manifests[path.Base(name)].lockfiles
	for dir := path.Dir(name); ; dir = path.Dir(dir) {
		for _, lockfile := range lockfiles {
			if present[path.Join(dir, lockfile)] {
				return true
			}
		}
		if dir == "." { // workspaces keep one lockfile at the top
			return false
		}
	}
}

// compiledFrom matches the comments in which "uv pip compile" and pip-compile
// name the file they read.
var compiledFrom = regexp.MustCompile(`#.*(pip[- ]compile .*|\(\S*)pyproject\.toml`)

// isCompiled reports whether a list of requirements beside a pyproject.toml, or
// in a folder named requirements there, was made from it.
func isCompiled(root *os.Root, name string, files []string) bool {
	if path.Base(name) != "pyproject.toml" {
		return false
	}
	folders := []string{path.Dir(name), path.Join(path.Dir(name), "requirements")}
	return slices.ContainsFunc(files, func(file string) bool {
		if !RequirementsFile(file) || !slices.Contains(folders, path.Dir(file)) {
			return false
		}
		data, err := readFile(root, file)
		return err == nil && compiledFrom.Match(data)
	})
}

// asksForPackages reports whether a manifest asks for any package. Many
// package.json and pyproject.toml files only hold settings of tools. One that
// is not understood counts, so that nothing is left out without a word.
func asksForPackages(root *os.Root, name string) bool {
	kind := manifests[path.Base(name)]
	if kind.text != nil {
		data, err := readFile(root, name)
		return err != nil || kind.text.Match(data)
	}
	if kind.tables == nil {
		return true
	}
	decode := decodeJSON
	if path.Ext(name) == ".toml" {
		decode = decodeTOML
	}
	var content map[string]any
	data, err := readFile(root, name)
	if err != nil || decode(data, &content) != nil {
		return true
	}
	return slices.ContainsFunc(kind.tables, func(table string) bool {
		return kind.asks(content, strings.Split(table, "."))
	})
}

// asks reports whether the table at a path below value names a package.
func (m manifest) asks(value any, table []string) bool {
	switch value := value.(type) {
	case map[string]any:
		for name, inner := range value {
			found := false
			switch {
			case len(table) == 0:
				found = m.platform == nil || !m.platform.MatchString(name)
			case table[0] == name, table[0] == "*":
				found = m.asks(inner, table[1:])
			}
			if found {
				return true
			}
		}
		return false
	case []any:
		return len(value) > 0
	}
	return value != nil // a form that is not known
}
