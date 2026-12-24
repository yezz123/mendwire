package inventory

import (
	"encoding/json"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/glob"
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

// packageFile matches a wheel or a source archive.
var packageFile = regexp.MustCompile(`\.(whl|zip|tgz|tar(\.\w+)?)$`)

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
	wheelName  = regexp.MustCompile(`^([^-]+)-(\d[^-]*)-.+\.whl$`)
	sourceName = regexp.MustCompile(`^(.+)-(\d[^-]*)\.(?:tar\.gz|tar\.bz2|zip)$`)
)

// behind returns the release in the name of the file at an address, such as
// idna-3.10-py3-none-any.whl. Anything can be in a file like tool-3.10.zip, so
// there the name has to be that of the package.
func (r pythonRelease) behind(address string) (pythonRelease, bool) {
	link, err := url.Parse(address)
	if err != nil {
		return r, false
	}
	match := wheelName.FindStringSubmatch(path.Base(link.Path))
	if match == nil {
		match = sourceName.FindStringSubmatch(path.Base(link.Path))
		if match == nil || normalizePython(match[1]) != r.name {
			return r, false
		}
	}
	release := pythonRelease{normalizePython(match[1]), match[2]}
	if release.name == r.name && version.Compare(release.version, r.version) == 0 {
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

var (
	// pip begins a new line after each of these too, also in a comment.
	requirementEnd  = regexp.MustCompile(`[\r\v\f\x1c-\x1e\x{85}\x{2028}\x{2029}]`)
	requirementNote = regexp.MustCompile(`(^|\s)#.*`)
	requirementLine = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*((?:[=<>!~@(].*)?)$`)
	pinnedVersion   = regexp.MustCompile(`^={2,3}\s*([^\s,;#*]+)\s*$`)
)

// parseRequirements puts a line that ends in "\" together with the next one, as
// pip does.
func parseRequirements(file string, data []byte) ([]model.Component, error) {
	var components []model.Component
	var begun strings.Builder // the lines before in a requirement of several lines
	first := 0
	for number, text := range strings.Split(string(data)+"\n", "\n") {
		for _, line := range requirementEnd.Split(strings.TrimSuffix(text, "\r"), -1) {
			if begun.Len() == 0 {
				first = number + 1
			}
			isNote := strings.HasPrefix(strings.TrimSpace(line), "#") // it does not go on, whatever its end is
			if strings.HasSuffix(line, `\`) && !isNote {
				begun.WriteString(strings.Trim(line, `\`))
				continue
			}
			if isNote {
				line = ""
			}
			if component, ok := requirement(begun.String() + line); ok {
				component.Path, component.Line = file, first
				components = append(components, component)
			}
			begun.Reset()
		}
	}
	return components, nil
}

// requirement reads one requirement. It reports false for a comment, an option,
// a URL, a local path and prose.
func requirement(line string) (model.Component, bool) {
	line = requirementNote.ReplaceAllString(line, "")
	line, _, _ = strings.Cut(line, ";")  // environment markers
	line, _, _ = strings.Cut(line, " -") // options, such as --hash and -C
	line = strings.TrimSpace(line)
	match := requirementLine.FindStringSubmatch(line)
	if match == nil || strings.Contains(line, "://") || strings.HasPrefix(match[2], "@") {
		return model.Component{}, false
	}
	name := normalizePython(match[1])
	if pin := pinnedVersion.FindStringSubmatch(match[2]); pin != nil {
		return pkg(model.EcosystemPyPI, name, pin[1], "", 0)
	}
	return model.Component{Kind: model.KindPackage, Ecosystem: model.EcosystemPyPI, Name: name, Floating: true}, true
}

// includedList matches a line in which a list of requirements includes another.
var includedList = regexp.MustCompile(`^[ \t]*(?:-[rc]|--(?:requirement|constraint)\b)[ \t=]*["']?([^\s"'#]+)`)

// includeRequirements also reads the lists that others include, because their own
// names often do not say what they hold.
func (p *project) includeRequirements() {
	lists := slices.DeleteFunc(slices.Clone(p.Files), func(name string) bool { return !RequirementsFile(name) })
	found := map[string]bool{} // false for a list that is not there
	for _, name := range p.Files {
		found[name] = true
	}
	for i := 0; i < len(lists); i++ { // the lists that this finds can include others
		data, _ := readFile(p.root, lists[i])
		missing := false
		for line := range strings.Lines(string(data)) {
			match := includedList.FindStringSubmatch(line)
			if match == nil {
				continue
			}
			name := path.Join(path.Dir(lists[i]), match[1])
			if glob.MatchAny(p.options.Exclude, name) {
				continue
			}
			if _, known := found[name]; !known {
				info, err := p.root.Lstat(name)
				if found[name] = err == nil && info.Mode().IsRegular(); found[name] {
					p.read(p.root, name, parseRequirements)
					lists = append(lists, name)
				}
			}
			missing = missing || !found[name]
		}
		if missing { // the address of the list could hold a password
			p.Notices = append(p.Notices, model.Notice{
				Title: "Included requirements were not checked", Detail: lists[i] + " includes a list that is no file of the project.", Path: lists[i],
			})
		}
	}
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
