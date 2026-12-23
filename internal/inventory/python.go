package inventory

import (
	"encoding/json"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/yezz123/mendwire/internal/model"
)

// uvPackage is one package table in uv.lock.
type uvPackage struct {
	Name                 string                    `toml:"name"`
	Version              string                    `toml:"version"`
	Source               map[string]any            `toml:"source"`
	Dependencies         []uvDependency            `toml:"dependencies"`
	OptionalDependencies map[string][]uvDependency `toml:"optional-dependencies"`
	DevDependencies      map[string][]uvDependency `toml:"dev-dependencies"`
}

// uvDependency is one edge in uv.lock. Version is only written when the lock
// holds several versions of the package.
type uvDependency struct {
	Name    string   `toml:"name"`
	Version string   `toml:"version"`
	Extra   []string `toml:"extra"`
}

func parseUvLock(file string, data []byte, production []string) ([]model.Component, error) {
	var lock struct {
		Package  []uvPackage `toml:"package"`
		Manifest struct {
			Members []string `toml:"members"`
		} `toml:"manifest"`
	}
	if err := toml.Unmarshal(data, &lock); err != nil {
		return nil, err
	}
	scopes := uvScopes(lock.Package, lock.Manifest.Members, production)
	var components []model.Component
	for i, entry := range lock.Package {
		if hasAnyKey(entry.Source, "editable", "virtual", "directory") {
			continue // part of the project itself
		}
		if component, ok := pkg(model.EcosystemPyPI, normalizePython(entry.Name), entry.Version, file, 0); ok {
			component.Scope = scopes[i]
			components = append(components, component)
		}
	}
	return components, nil
}

// uvScopes follows the dependencies of the project's own packages. What their
// dependencies, extras and production groups reach runs with the project. What
// only their other groups reach does not.
func uvScopes(packages []uvPackage, members, production []string) map[int]model.Scope {
	byName := map[string][]int{}
	for i, entry := range packages {
		name := normalizePython(entry.Name)
		byName[name] = append(byName[name], i)
	}
	var runtime, development []uvDependency
	for _, i := range uvRoots(packages, members) {
		root := packages[i]
		runtime = append(runtime, root.Dependencies...)
		for _, extra := range slices.Sorted(maps.Keys(root.OptionalDependencies)) {
			runtime = append(runtime, root.OptionalDependencies[extra]...)
		}
		for _, group := range slices.Sorted(maps.Keys(root.DevDependencies)) {
			if deployed(group, production) {
				runtime = append(runtime, root.DevDependencies[group]...)
			} else {
				development = append(development, root.DevDependencies[group]...)
			}
		}
	}
	scopes := map[int]model.Scope{}
	for i := range uvReach(packages, byName, development) {
		scopes[i] = model.ScopeDevelopment
	}
	for i := range uvReach(packages, byName, runtime) {
		scopes[i] = model.ScopeRuntime // a package reached both ways runs with the project
	}
	return scopes
}

// deployed reports whether a dependency group runs in production.
func deployed(group string, production []string) bool {
	return slices.ContainsFunc(production, func(name string) bool { return normalizePython(name) == normalizePython(group) })
}

// uvRoots returns the workspace members, or the project at the lock's own
// directory when there is no workspace.
func uvRoots(packages []uvPackage, members []string) []int {
	var roots []int
	for i, entry := range packages {
		if len(members) > 0 {
			if slices.ContainsFunc(members, func(member string) bool { return normalizePython(member) == normalizePython(entry.Name) }) {
				roots = append(roots, i)
			}
		} else if entry.Source["editable"] == "." || entry.Source["virtual"] == "." {
			roots = append(roots, i)
		}
	}
	return roots
}

// uvReach returns the packages that the dependencies lead to, following the
// extras that each edge asks for.
func uvReach(packages []uvPackage, byName map[string][]int, start []uvDependency) map[int]bool {
	type step struct {
		index int
		extra string // "" for the package's own dependencies
	}
	reached := map[int]bool{}
	followed := map[step]bool{}
	queue := slices.Clone(start)
	for len(queue) > 0 {
		dependency := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		for _, i := range byName[normalizePython(dependency.Name)] {
			if dependency.Version != "" && packages[i].Version != dependency.Version {
				continue
			}
			reached[i] = true
			for _, extra := range append([]string{""}, dependency.Extra...) {
				if followed[step{i, extra}] {
					continue
				}
				followed[step{i, extra}] = true
				if extra == "" {
					queue = append(queue, packages[i].Dependencies...)
				} else {
					queue = append(queue, packages[i].OptionalDependencies[extra]...)
				}
			}
		}
	}
	return reached
}

// packageFile matches a wheel or a source archive.
var packageFile = regexp.MustCompile(`\.(whl|zip|tgz|tar(\.\w+)?)$`)

// parsePoetryLock also reads pdm.lock, which uses the same package tables. PDM
// lists extras among the groups, so there they do not tell the scope.
func parsePoetryLock(file string, data []byte, production []string) ([]model.Component, error) {
	var lock struct {
		Package []struct {
			Name    string   `toml:"name"`
			Version string   `toml:"version"`
			Groups  []string `toml:"groups"`
			Path    string   `toml:"path"` // written by PDM, for a folder or a package file
			Source  struct {
				Type string `toml:"type"`
			} `toml:"source"` // written by Poetry
		} `toml:"package"`
	}
	if err := toml.Unmarshal(data, &lock); err != nil {
		return nil, err
	}
	var components []model.Component
	for _, entry := range lock.Package {
		if entry.Source.Type == "directory" || entry.Path != "" && !packageFile.MatchString(entry.Path) {
			continue // part of the project itself
		}
		if component, ok := pkg(model.EcosystemPyPI, normalizePython(entry.Name), entry.Version, file, 0); ok {
			if path.Base(file) == "poetry.lock" {
				component.Scope = poetryScope(entry.Groups, production)
			}
			components = append(components, component)
		}
	}
	return components, nil
}

// poetryScope returns the scope of a package from the groups that need it.
// Poetry writes them since version 2, and calls the project's own group "main".
func poetryScope(groups, production []string) model.Scope {
	if len(groups) == 0 {
		return ""
	}
	if slices.ContainsFunc(groups, func(group string) bool { return group == "main" || deployed(group, production) }) {
		return model.ScopeRuntime
	}
	return model.ScopeDevelopment
}

// parsePipfileLock leaves the scope open for a category that the project named
// itself, because it can be for anything.
func parsePipfileLock(file string, data []byte, production []string) ([]model.Component, error) {
	var lock map[string]json.RawMessage
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, err
	}
	delete(lock, "_meta") // everything else is a category
	scopes := map[string]model.Scope{"default": model.ScopeRuntime, "develop": scopeOf(true, "dev-packages", production)}
	var components []model.Component
	for category, text := range lock {
		var packages map[string]struct {
			Version string `json:"version"`
		}
		if err := json.Unmarshal(text, &packages); err != nil {
			return nil, err
		}
		for name, entry := range packages {
			value := strings.TrimLeft(entry.Version, "=")
			if component, ok := pkg(model.EcosystemPyPI, normalizePython(name), value, file, 0); ok {
				component.Scope = scopes[category]
				components = append(components, component)
			}
		}
	}
	return components, nil
}

var (
	requirementNote = regexp.MustCompile(`(^|\s)#.*`)
	requirementLine = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*((?:[=<>!~@(].*)?)$`)
	pinnedVersion   = regexp.MustCompile(`^={2,3}\s*([^\s,;#*]+)\s*$`)
)

func parseRequirements(file string, data []byte) ([]model.Component, error) {
	var components []model.Component
	for number, line := range strings.Split(string(data), "\n") {
		line = requirementNote.ReplaceAllString(line, "")
		line, _, _ = strings.Cut(line, ";") // environment markers
		line, _, _ = strings.Cut(line, " --")
		line = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(line), `\`))
		match := requirementLine.FindStringSubmatch(line)
		if match == nil || strings.Contains(line, "://") || strings.HasPrefix(match[2], "@") {
			continue // a comment, an option, a URL, a local path or prose
		}
		name := normalizePython(match[1])
		if pin := pinnedVersion.FindStringSubmatch(match[2]); pin != nil {
			if component, ok := pkg(model.EcosystemPyPI, name, pin[1], file, number+1); ok {
				components = append(components, component)
			}
			continue
		}
		components = append(components, model.Component{
			Kind: model.KindPackage, Ecosystem: model.EcosystemPyPI, Name: name,
			Path: file, Line: number + 1, Floating: true,
		})
	}
	return components, nil
}

func normalizePython(name string) string { return model.PackageName(model.EcosystemPyPI, name) }

func hasAnyKey(values map[string]any, keys ...string) bool {
	for _, key := range keys {
		if _, ok := values[key]; ok {
			return true
		}
	}
	return false
}
