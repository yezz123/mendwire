package inventory

import (
	"encoding/json"
	"strings"

	"github.com/yezz123/mendwire/internal/model"
)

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

func parseBunLock(file string, data []byte) ([]model.Component, error) {
	var lock bunLock
	if err := decodeJSON(stripTrailingCommas(data), &lock); err != nil {
		return nil, err
	}
	scopes := lock.scopes()
	var components []model.Component
	for key, entry := range lock.Packages {
		if len(entry) == 0 {
			continue
		}
		name, value, _ := cutSpecifier(jsonText(entry[0]))
		if len(entry) > 1 { // the address is empty for the public registry
			name, value = downloaded(jsonText(entry[1]), name, value)
		}
		if component, ok := pkg(model.EcosystemNPM, name, value, file, 0); ok {
			component.Scope = scopes[key]
			components = append(components, component)
		}
	}
	return components, nil
}

// scopes returns the scope of each entry by its key. A key such as vitest/vite
// is the vite that only vitest uses.
func (l bunLock) scopes() map[string]model.Scope {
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
		development = append(development, foundTools...)
	}
	if !complete {
		return nil
	}
	return graph[string]{func(key string) ([]string, bool) {
		for _, part := range l.Packages[key][1:] {
			var dependencies bunDependencies
			if len(part) > 0 && part[0] == '{' && decodeJSON(part, &dependencies) == nil {
				return needs(key, dependencies)
			}
		}
		return nil, true // a project of the workspace has its own entry there
	}}.scopes(runtime, development)
}

// maxBunKey is longer than any real key. The time for all steps up from a key
// grows with the square of its length.
const maxBunKey = 1000

// find looks for a package first below the one that needs it, and then step by
// step further up.
func (l bunLock) find(key, name string) string {
	if len(key) > maxBunKey {
		return ""
	}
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
	parent, _, nested := strings.CutLast(key, "/")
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
