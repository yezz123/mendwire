package inventory

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/goccy/go-yaml"
	yamlparser "github.com/goccy/go-yaml/parser"

	"github.com/yezz123/mendwire/internal/model"
)

type packageLock struct {
	// Packages is used by lockfile versions 2 and 3.
	Packages map[string]struct {
		Name    string `json:"name"`
		Version string `json:"version"`
		Link    bool   `json:"link"`
		Dev     bool   `json:"dev"`
	} `json:"packages"`
	// Dependencies is used by version 1.
	Dependencies map[string]packageLockDependency `json:"dependencies"`
}

type packageLockDependency struct {
	Version      string                           `json:"version"`
	Dev          bool                             `json:"dev"`
	Dependencies map[string]packageLockDependency `json:"dependencies"`
}

// parsePackageLock takes the scope from npm, which marks with "dev" what only
// development packages need. With "devOptional" it can also be in production.
func parsePackageLock(file string, data []byte, production []string) ([]model.Component, error) {
	scope := func(dev bool) model.Scope {
		if dev && !slices.Contains(production, npmDevelopment) {
			return model.ScopeDevelopment
		}
		return model.ScopeRuntime
	}
	var lock packageLock
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, err
	}
	var components []model.Component
	for location, entry := range lock.Packages {
		_, name, installed := cutLast(location, "node_modules/")
		if !installed || entry.Link {
			continue // the project itself, or a workspace
		}
		if entry.Name != "" {
			name = entry.Name // installed under an alias
		}
		if component, ok := pkg(model.EcosystemNPM, name, entry.Version, file, 0); ok {
			component.Scope = scope(entry.Dev)
			components = append(components, component)
		}
	}
	if len(lock.Packages) > 0 {
		return components, nil
	}

	var visit func(map[string]packageLockDependency)
	visit = func(dependencies map[string]packageLockDependency) {
		for name, entry := range dependencies {
			value := entry.Version
			if alias, ok := strings.CutPrefix(value, "npm:"); ok {
				name, value, _ = cutLast(alias, "@")
			}
			if component, ok := pkg(model.EcosystemNPM, name, value, file, 0); ok {
				component.Scope = scope(entry.Dev)
				components = append(components, component)
			}
			visit(entry.Dependencies)
		}
	}
	visit(lock.Dependencies)
	return components, nil
}

// pnpmOldKey matches name/1.0.0 and name/1.0.0_peer@2.0.0.
var pnpmOldKey = regexp.MustCompile(`^(.+)/(\d+\.\d+\.\d+[^/_@]*)(?:_.*)?$`)

type pnpmLock struct {
	Packages map[string]struct {
		// Dev is written before version 9. It is missing for a package that is
		// needed both ways.
		Dev *bool `yaml:"dev"`
	} `yaml:"packages"`
	// Importers are the projects in the workspace.
	Importers map[string]struct {
		Dependencies map[string]pnpmDependency `yaml:"dependencies"`
		Optional     map[string]pnpmDependency `yaml:"optionalDependencies"`
		Development  map[string]pnpmDependency `yaml:"devDependencies"`
	} `yaml:"importers"`
	// Snapshots hold the dependencies of each package since version 9.
	Snapshots map[string]struct {
		Dependencies map[string]string `yaml:"dependencies"`
		Optional     map[string]string `yaml:"optionalDependencies"`
	} `yaml:"snapshots"`
}

// pnpmDependency is a table since version 6 and only the version before that.
type pnpmDependency struct{ Version string }

// UnmarshalYAML implements yaml.InterfaceUnmarshaler.
func (d *pnpmDependency) UnmarshalYAML(decode func(any) error) error {
	var table struct {
		Version string `yaml:"version"`
	}
	if err := decode(&table); err == nil {
		d.Version = table.Version
		return nil
	}
	return decode(&d.Version)
}

// parsePnpmLock reads every YAML document of the file. Newer versions write
// two: first what pnpm itself needs, then the project. Each document gets its
// own scopes, so nothing tells how pnpm's packages are used.
//
// The file is split here and each document is decoded on its own, because the
// decoder stops at an empty document and so hides the ones after it.
func parsePnpmLock(file string, data []byte, production []string) ([]model.Component, error) {
	data = bytes.TrimPrefix(data, []byte("\ufeff")) // a byte order mark would hide the first key
	var components []model.Component
	for _, document := range yamlDocuments(data) {
		parsed, err := yamlparser.ParseBytes(document, 0)
		if err != nil {
			return nil, fmt.Errorf("invalid YAML: %w", err)
		}
		// One part is one document. Anything else means that the parser found a
		// border that the split did not, and it may have dropped what follows.
		if len(parsed.Docs) != 1 || parsed.Docs[0].Body == nil {
			return nil, errors.New("invalid YAML: a part of the file is not one document")
		}
		var lock pnpmLock
		if err := yaml.NodeToValue(parsed.Docs[0].Body, &lock); err != nil {
			return nil, fmt.Errorf("invalid YAML: %w", err)
		}
		scopes := lock.scopes(production)
		for key, entry := range lock.Packages {
			name, value := pnpmPackage(key)
			component, ok := pkg(model.EcosystemNPM, name, value, file, 0)
			if !ok {
				continue
			}
			component.Scope = scopes[name+"@"+value]
			if entry.Dev != nil {
				component.Scope = model.ScopeRuntime
				if *entry.Dev && !slices.Contains(production, npmDevelopment) {
					component.Scope = model.ScopeDevelopment
				}
			}
			components = append(components, component)
		}
	}
	return components, nil
}

// yamlDocuments splits a YAML stream at its document markers and returns the
// parts that hold a document. A marker starts a line: "---" begins a document
// and stays with it, since content such as a tag may follow on its line, and
// "..." ends one. Content inside a document is never at the start of a line
// with a marker, so a block scalar cannot hide one.
//
// A part with only blank lines and comments holds no document. Neither does
// one with only directives such as %YAML, when the "---" of their document
// follows.
func yamlDocuments(data []byte) [][]byte {
	var documents [][]byte
	start, content, directives := 0, false, false
	flush := func(end int, header bool) {
		if content || directives && !header {
			documents = append(documents, data[start:end])
		}
		start, content, directives = end, false, false
	}
	for at := 0; at < len(data); {
		end := at + yamlLine(data[at:])
		line := data[at:end]
		directive := line[0] == '%'
		switch {
		case yamlHeader(line):
			flush(at, true)
			line = line[3:]
		case bytes.HasPrefix(line, []byte("...")):
			// The decoder ends a document here whatever follows the dots, so
			// the rest of the line goes to the next part: only a comment
			// there is valid.
			flush(at, false)
			start = at + 3
			line = line[3:]
		}
		switch text := bytes.Trim(line, " \t\r\n"); {
		case len(text) == 0 || text[0] == '#':
		case directive:
			directives = true
		default:
			content = true
		}
		at = end
	}
	flush(len(data), false)
	return documents
}

// yamlHeader tells whether a line starts a document: "---" alone or followed
// by white space.
func yamlHeader(line []byte) bool {
	return bytes.HasPrefix(line, []byte("---")) && (len(line) == 3 || bytes.IndexByte([]byte(" \t\r\n"), line[3]) >= 0)
}

// yamlLine returns the length of the first line with its line break, which is
// "\n", "\r\n" or "\r".
func yamlLine(data []byte) int {
	at := bytes.IndexAny(data, "\r\n")
	switch {
	case at < 0:
		return len(data)
	case data[at] == '\r' && at+1 < len(data) && data[at+1] == '\n':
		return at + 2
	}
	return at + 1
}

// pnpmPackage splits a key. Keys are name@1.0.0 since version 9,
// /name@1.0.0(peer) in 6 and /name/1.0.0 before that.
func pnpmPackage(key string) (name, value string) {
	key, _, _ = strings.Cut(strings.TrimPrefix(key, "/"), "(")
	if match := pnpmOldKey.FindStringSubmatch(key); match != nil {
		return match[1], match[2]
	}
	name, value, _ = cutLast(key, "@")
	return name, value
}

// scopes returns the scope of each package by name and version.
func (l pnpmLock) scopes(production []string) map[string]model.Scope {
	// find returns the snapshot for a dependency. An alias names the real
	// package in its version.
	find := func(name, value string) (string, bool) {
		for _, key := range []string{name + "@" + value, value} {
			if _, known := l.Snapshots[key]; known {
				return key, true
			}
		}
		return "", strings.HasPrefix(value, "link:") // another project of the workspace
	}
	complete := len(l.Snapshots) > 0
	var runtime, development []string
	for _, importer := range l.Importers {
		add := func(to *[]string, dependencies map[string]pnpmDependency) {
			for name, dependency := range dependencies {
				key, known := find(name, dependency.Version)
				complete = complete && known
				if key != "" {
					*to = append(*to, key)
				}
			}
		}
		add(&runtime, importer.Dependencies)
		add(&runtime, importer.Optional)
		if slices.Contains(production, npmDevelopment) {
			add(&runtime, importer.Development)
		} else {
			add(&development, importer.Development)
		}
	}
	if !complete {
		return nil
	}
	scopes := map[string]model.Scope{}
	reached := graph{func(key string) ([]string, bool) {
		var next []string
		all := true
		entry := l.Snapshots[key]
		for _, dependencies := range []map[string]string{entry.Dependencies, entry.Optional} {
			for name, value := range dependencies {
				found, known := find(name, value)
				all = all && known
				if found != "" {
					next = append(next, found)
				}
			}
		}
		return next, all
	}}.scopes(runtime, development)
	for key, scope := range reached { // one package can have several snapshots
		name, value := pnpmPackage(key)
		if earlier, known := scopes[name+"@"+value]; known {
			scope = wider(earlier, scope)
		}
		scopes[name+"@"+value] = scope
	}
	return scopes
}

var (
	yarnVersion    = regexp.MustCompile(`^\s+version:?\s+"?([^"\s]+)"?\s*$`)
	yarnResolution = regexp.MustCompile(`^\s+resolution:\s+"(.+)@npm:([^"]+)"\s*$`)
)

// parseYarnLock reads both the classic format and the YAML of later versions,
// which share the same shape line by line.
func parseYarnLock(file string, data []byte) ([]model.Component, error) {
	var components []model.Component
	var name string
	for number, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSuffix(line, "\r")
		switch {
		case line == "" || line[0] == '#':
		case line[0] != ' ':
			name = yarnPackageName(line)
		default:
			if match := yarnVersion.FindStringSubmatch(line); match != nil {
				if component, ok := pkg(model.EcosystemNPM, name, match[1], file, number+1); ok {
					components = append(components, component)
				}
			} else if match := yarnResolution.FindStringSubmatch(line); match != nil && len(components) > 0 {
				components[len(components)-1].Name = match[1] // resolves aliases
			}
		}
	}
	return components, nil
}

// yarnPackageName reads the package from an entry header such as
// `"@babel/core@^7.0.0", "@babel/core@^7.1.0":`.
func yarnPackageName(header string) string {
	first, _, _ := strings.Cut(strings.TrimSuffix(header, ":"), ",")
	first = strings.Trim(first, `" `)
	separator := strings.Index(first[min(1, len(first)):], "@") + 1
	if separator <= 0 {
		return ""
	}
	name, specifier := first[:separator], first[separator+1:]
	if strings.HasPrefix(specifier, "workspace:") {
		return ""
	}
	if alias, ok := strings.CutPrefix(specifier, "npm:"); ok {
		if target, _, found := cutLast(alias, "@"); found && target != "" {
			return target
		}
	}
	return name
}

type bunLock struct {
	Workspaces map[string]struct {
		Name string `json:"name"`
		bunDependencies
		Development map[string]string `json:"devDependencies"`
	} `json:"workspaces"`
	Packages map[string][]json.RawMessage `json:"packages"`
}

type bunDependencies struct {
	Dependencies map[string]string `json:"dependencies"`
	Optional     map[string]string `json:"optionalDependencies"`
	Peers        map[string]string `json:"peerDependencies"`
}

func parseBunLock(file string, data []byte, production []string) ([]model.Component, error) {
	var lock bunLock
	if err := json.Unmarshal(stripTrailingCommas(data), &lock); err != nil {
		return nil, err
	}
	scopes := lock.scopes(production)
	var components []model.Component
	for key, entry := range lock.Packages {
		var identifier string
		if len(entry) == 0 || json.Unmarshal(entry[0], &identifier) != nil {
			continue
		}
		name, value, _ := cutLast(identifier, "@")
		if component, ok := pkg(model.EcosystemNPM, name, value, file, 0); ok {
			component.Scope = scopes[key]
			components = append(components, component)
		}
	}
	return components, nil
}

// scopes returns the scope of each entry by its key. A key such as vitest/vite
// is the vite that only vitest uses.
func (l bunLock) scopes(production []string) map[string]model.Scope {
	// needs lists the entries for some dependencies of the package at a key. Only
	// optional and peer dependencies may be missing.
	needs := func(key string, dependencies bunDependencies) ([]string, bool) {
		var found []string
		complete := true
		for i, names := range []map[string]string{dependencies.Dependencies, dependencies.Optional, dependencies.Peers} {
			for name := range names {
				if entry := l.find(key, name); entry != "" {
					found = append(found, entry)
				} else if i == 0 {
					complete = false
				}
			}
		}
		return found, complete
	}
	complete := len(l.Workspaces) > 0
	var runtime, development []string
	for path, workspace := range l.Workspaces {
		key := workspace.Name
		if path == "" {
			key = ""
		}
		tools := bunDependencies{Dependencies: workspace.Development}
		found, all := needs(key, workspace.bunDependencies)
		foundTools, allTools := needs(key, tools)
		complete = complete && all && allTools
		runtime = append(runtime, found...)
		if slices.Contains(production, npmDevelopment) {
			runtime = append(runtime, foundTools...)
		} else {
			development = append(development, foundTools...)
		}
	}
	if !complete {
		return nil
	}
	return graph{func(key string) ([]string, bool) {
		for _, part := range l.Packages[key][1:] {
			var dependencies bunDependencies
			if len(part) > 0 && part[0] == '{' && json.Unmarshal(part, &dependencies) == nil {
				return needs(key, dependencies)
			}
		}
		return nil, true // a project of the workspace has its own entry there
	}}.scopes(runtime, development)
}

// find looks for a package first below the one that needs it, and then step by
// step further up.
func (l bunLock) find(key, name string) string {
	for ; key != ""; key = bunParent(key) {
		if candidate := key + "/" + name; len(l.Packages[candidate]) > 0 {
			return candidate
		}
	}
	if len(l.Packages[name]) > 0 {
		return name
	}
	return ""
}

// bunParent returns the key one step further up. "@scope/name" is one step.
func bunParent(key string) string {
	parent, _, nested := cutLast(key, "/")
	if !nested {
		return ""
	}
	if start := strings.LastIndex(parent, "/") + 1; strings.HasPrefix(parent[start:], "@") {
		return strings.TrimSuffix(parent[:start], "/")
	}
	return parent
}

// stripTrailingCommas turns the relaxed JSON that Bun writes into strict JSON.
func stripTrailingCommas(data []byte) []byte {
	out := make([]byte, 0, len(data))
	inString := false
	for i := 0; i < len(data); i++ {
		b := data[i]
		switch {
		case inString && b == '\\' && i+1 < len(data):
			out = append(out, b, data[i+1])
			i++
			continue
		case b == '"':
			inString = !inString
		case !inString && b == ',':
			next := i + 1
			for next < len(data) && strings.IndexByte(" \t\r\n", data[next]) >= 0 {
				next++
			}
			if next < len(data) && (data[next] == '}' || data[next] == ']') {
				continue
			}
		}
		out = append(out, b)
	}
	return out
}

// cutLast is strings.Cut around the last separator.
func cutLast(text, separator string) (before, after string, found bool) {
	if i := strings.LastIndex(text, separator); i >= 0 {
		return text[:i], text[i+len(separator):], true
	}
	return text, "", false
}
