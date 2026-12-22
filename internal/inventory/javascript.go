package inventory

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/goccy/go-yaml"

	"github.com/yezz123/mendwire/internal/model"
)

type packageLock struct {
	// Packages is used by lockfile versions 2 and 3.
	Packages map[string]struct {
		Name    string `json:"name"`
		Version string `json:"version"`
		Link    bool   `json:"link"`
	} `json:"packages"`
	// Dependencies is used by version 1.
	Dependencies map[string]packageLockDependency `json:"dependencies"`
}

type packageLockDependency struct {
	Version      string                           `json:"version"`
	Dependencies map[string]packageLockDependency `json:"dependencies"`
}

func parsePackageLock(file string, data []byte) ([]model.Component, error) {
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

func parsePnpmLock(file string, data []byte) ([]model.Component, error) {
	var lock struct {
		Packages map[string]any `yaml:"packages"`
	}
	if err := yaml.Unmarshal(data, &lock); err != nil {
		return nil, fmt.Errorf("invalid YAML: %w", err)
	}
	var components []model.Component
	for key := range lock.Packages {
		// Keys are name@1.0.0 since version 9, /name@1.0.0(peer) in 6 and
		// /name/1.0.0 before that.
		key, _, _ = strings.Cut(strings.TrimPrefix(key, "/"), "(")
		name, value, _ := cutLast(key, "@")
		if match := pnpmOldKey.FindStringSubmatch(key); match != nil {
			name, value = match[1], match[2]
		}
		if component, ok := pkg(model.EcosystemNPM, name, value, file, 0); ok {
			components = append(components, component)
		}
	}
	return components, nil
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

func parseBunLock(file string, data []byte) ([]model.Component, error) {
	var lock struct {
		Packages map[string][]json.RawMessage `json:"packages"`
	}
	if err := json.Unmarshal(stripTrailingCommas(data), &lock); err != nil {
		return nil, err
	}
	var components []model.Component
	for _, entry := range lock.Packages {
		var identifier string
		if len(entry) == 0 || json.Unmarshal(entry[0], &identifier) != nil {
			continue
		}
		name, value, _ := cutLast(identifier, "@")
		if component, ok := pkg(model.EcosystemNPM, name, value, file, 0); ok {
			components = append(components, component)
		}
	}
	return components, nil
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
