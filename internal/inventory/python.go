package inventory

import (
	"encoding/json"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/version"
)

// uvPackage is one package table in uv.lock.
type uvPackage struct {
	Name                 string                    `json:"name"`
	Version              string                    `json:"version"`
	Source               map[string]any            `json:"source"`
	Dependencies         []uvDependency            `json:"dependencies"`
	OptionalDependencies map[string][]uvDependency `json:"optional-dependencies"`
	DevDependencies      map[string][]uvDependency `json:"dev-dependencies"`
}

// uvDependency is one edge in uv.lock. Version is only written when the lock
// holds several versions of the package.
type uvDependency struct {
	Name    string   `json:"name"`
	Version string   `json:"version"`
	Extra   []string `json:"extra"`
}

// uvLock returns a parser that counts the production groups as part of the
// project.
func uvLock(production []string) parser {
	return func(file string, data []byte) ([]model.Component, error) {
		var lock struct {
			Package  []uvPackage `json:"package"`
			Manifest struct {
				Members []string `json:"members"`
			} `json:"manifest"`
		}
		if err := decodeTOML(data, &lock); err != nil {
			return nil, err
		}
		scopes := uvScopes(lock.Package, lock.Manifest.Members, production)
		var components []model.Component
		for _, entry := range lock.Package {
			if hasAnyKey(entry.Source, "editable", "virtual", "directory") {
				continue // part of the project itself
			}
			if component, ok := pkg(model.EcosystemPyPI, normalizePython(entry.Name), entry.Version, file, 0); ok {
				component.Scope = scopes[uvStep{name: component.Name, version: entry.Version}]
				components = append(components, component)
			}
		}
		return components, nil
	}
}

// uvStep is what a dependency in uv.lock asks for: a package, or one of its
// extras.
type uvStep struct {
	name    string
	version string // "" for all versions in the lock
	extra   string // "" for the package itself
}

// uvScopes follows the dependencies of the project's own packages. What their
// dependencies, extras and production groups reach runs with the project. What
// only their other groups reach does not.
func uvScopes(packages []uvPackage, members, production []string) map[uvStep]model.Scope {
	needs, versions := map[uvStep][]uvDependency{}, map[uvStep][]uvStep{}
	add := func(step uvStep, dependencies []uvDependency) {
		if _, known := needs[step]; !known {
			all := uvStep{name: step.name, extra: step.extra}
			versions[all] = append(versions[all], step)
		}
		needs[step] = append(needs[step], dependencies...)
	}
	for _, entry := range packages {
		step := uvStep{name: normalizePython(entry.Name), version: entry.Version}
		add(step, entry.Dependencies)
		for extra, dependencies := range entry.OptionalDependencies {
			step.extra = extra
			add(step, dependencies)
		}
	}
	// find returns what the dependencies ask for.
	find := func(dependencies []uvDependency) []uvStep {
		var found []uvStep
		for _, dependency := range dependencies {
			step := uvStep{name: normalizePython(dependency.Name), version: dependency.Version}
			found = append(found, step)
			for _, extra := range dependency.Extra {
				step.extra = extra
				found = append(found, step)
			}
		}
		return found
	}
	var runtime, development []uvStep
	for _, i := range uvRoots(packages, members) {
		runtime = append(runtime, find(packages[i].Dependencies)...)
		for _, dependencies := range packages[i].OptionalDependencies {
			runtime = append(runtime, find(dependencies)...)
		}
		for group, dependencies := range packages[i].DevDependencies {
			if hasGroup(production, group) {
				runtime = append(runtime, find(dependencies)...)
			} else {
				development = append(development, find(dependencies)...)
			}
		}
	}
	return graph[uvStep]{func(step uvStep) ([]uvStep, bool) {
		return append(find(needs[step]), versions[step]...), true
	}}.scopes(runtime, development)
}

// hasGroup reports whether a list names a dependency group.
func hasGroup(groups []string, group string) bool {
	return slices.ContainsFunc(groups, func(name string) bool { return normalizePython(name) == normalizePython(group) })
}

// uvRoots returns the workspace members, or the project at the lock's own
// directory when there is no workspace.
func uvRoots(packages []uvPackage, members []string) []int {
	isMember := map[string]bool{}
	for _, member := range members {
		isMember[normalizePython(member)] = true
	}
	var roots []int
	for i, entry := range packages {
		if len(members) > 0 {
			if isMember[normalizePython(entry.Name)] {
				roots = append(roots, i)
			}
		} else if entry.Source["editable"] == "." || entry.Source["virtual"] == "." {
			roots = append(roots, i)
		}
	}
	return roots
}

// pythonArchive is how the name of a wheel or a source archive ends.
const pythonArchive = `(?i:\.(?:whl|zip|t[bgx]z|tlz|tar(?:\.\w+)?))`

var packageFile = regexp.MustCompile(pythonArchive + `$`)

// poetryLock returns a parser that counts the production groups as part of the
// project. It also reads pdm.lock, which uses the same package tables. PDM lists
// extras among the groups, so there they do not tell the scope.
func poetryLock(production []string) parser {
	return func(file string, data []byte) ([]model.Component, error) {
		var lock struct {
			Package []struct {
				Name    string   `json:"name"`
				Version string   `json:"version"`
				Groups  []string `json:"groups"`
				Path    string   `json:"path"` // written by PDM, for a folder or a package file
				URL     string   `json:"url"`  // the same for an address
				Source  struct {
					Type string `json:"type"`
					URL  string `json:"url"`
				} `json:"source"` // written by Poetry
				Files []struct {
					URL string `json:"url"` // PDM writes it if the project asks for that
				} `json:"files"`
			} `json:"package"`
		}
		if err := decodeTOML(data, &lock); err != nil {
			return nil, err
		}
		var components []model.Component
		for _, entry := range lock.Package {
			if entry.Source.Type == "directory" || entry.Path != "" && !packageFile.MatchString(entry.Path) {
				continue // part of the project itself
			}
			label := pythonRelease{normalizePython(entry.Name), entry.Version}
			addresses := []string{entry.Path, entry.URL, entry.Source.URL}
			for _, download := range entry.Files {
				addresses = append(addresses, download.URL)
			}
			for release := range label.installed(addresses...) {
				if component, ok := pkg(model.EcosystemPyPI, release.name, release.version, file, 0); ok {
					if path.Base(file) == "poetry.lock" {
						component.Scope = poetryScope(entry.Groups, production)
					}
					components = append(components, component)
				}
			}
		}
		return components, nil
	}
}

// pythonRelease is a package on PyPI, by its normal name, and its version.
type pythonRelease struct{ name, version string }

// installed returns what gets installed for an entry of a lockfile. If it has
// the addresses of files, Poetry and PDM take those, and do not compare them
// with the name and the version in the entry.
func (r pythonRelease) installed(addresses ...string) map[pythonRelease]bool {
	releases := map[pythonRelease]bool{}
	for _, address := range addresses {
		if release, ok := r.behind(address); ok {
			releases[release] = true
		}
	}
	if len(releases) == 0 {
		releases[r] = true
	}
	return releases
}

var (
	// The environment can fill in a part that has a "$".
	wheelName  = regexp.MustCompile(`^([^-$\s]+)-(\d[^-$]*)-.+\.whl$`)
	sourceName = regexp.MustCompile(`^([^$\s]+)-(\d[^-$]*)` + pythonArchive + `$`)
	// unclearName matches where GitHub, GitLab and Bitbucket have the archive of a
	// tag or a branch, whose name it has: release-1.2.zip. It also matches a file
	// with two numbers, such as foo-1.2-1.zip.
	unclearName = regexp.MustCompile(`/(?:archive|get)/|-\d[^/]*-\d[^/]*$`)
)

// behind returns the release in the name of the file at an address or in a folder,
// such as idna-3.10-py3-none-any.whl. Anything can be in a file like tool-3.10.zip,
// so there the name has to be that of the package. If that is not known, the file
// must not have an unclear name.
func (r pythonRelease) behind(address string) (pythonRelease, bool) {
	address, _, _ = strings.Cut(strings.TrimPrefix(address, "file:"), "#")
	address, _, _ = strings.Cut(address, "?")
	address, err := url.PathUnescape(strings.ReplaceAll(address, `\`, "/")) // a path on Windows
	if err != nil {
		return r, false
	}
	match := wheelName.FindStringSubmatch(path.Base(address))
	if match == nil {
		match = sourceName.FindStringSubmatch(path.Base(address))
		if match == nil || r.name != "" && normalizePython(match[1]) != r.name || r.name == "" && unclearName.MatchString(address) {
			return r, false
		}
	}
	release := pythonRelease{normalizePython(match[1]), match[2]}
	if release.name == r.name && r.version != "" && version.Compare(release.version, r.version) == 0 {
		return r, true // the same, but it can be written in another way: 2020.06.20
	}
	return release, true
}

// poetryScope returns the scope of a package from the groups that need it.
// Poetry writes them since version 2, and calls the project's own group "main".
func poetryScope(groups, production []string) model.Scope {
	if len(groups) == 0 {
		return ""
	}
	if slices.ContainsFunc(groups, func(group string) bool { return group == "main" || hasGroup(production, group) }) {
		return model.ScopeRuntime
	}
	return model.ScopeDevelopment
}

// parsePipfileLock leaves the scope open for a category that the project named
// itself, because it can be for anything.
func parsePipfileLock(file string, data []byte) ([]model.Component, error) {
	var lock map[string]json.RawMessage
	if err := decodeJSON(data, &lock); err != nil {
		return nil, err
	}
	delete(lock, "_meta") // everything else is a category
	scopes := map[string]model.Scope{"default": model.ScopeRuntime, "develop": model.ScopeDevelopment}
	var components []model.Component
	for category, text := range lock {
		var packages map[string]struct {
			Version string `json:"version"`
			File    string `json:"file"` // an address in place of an index
		}
		if err := decodeJSON(text, &packages); err != nil {
			return nil, err
		}
		for name, entry := range packages {
			label := pythonRelease{normalizePython(name), strings.TrimLeft(entry.Version, "=")}
			for release := range label.installed(entry.File) {
				if component, ok := pkg(model.EcosystemPyPI, release.name, release.version, file, 0); ok {
					component.Scope = scopes[category]
					components = append(components, component)
				}
			}
		}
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
