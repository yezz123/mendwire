package inventory

import (
	"encoding/json"
	"regexp"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/yezz123/mendwire/internal/model"
)

func parseUvLock(file string, data []byte) ([]model.Component, error) {
	var lock struct {
		Package []struct {
			Name    string         `toml:"name"`
			Version string         `toml:"version"`
			Source  map[string]any `toml:"source"`
		} `toml:"package"`
	}
	if err := toml.Unmarshal(data, &lock); err != nil {
		return nil, err
	}
	var components []model.Component
	for _, entry := range lock.Package {
		if hasAnyKey(entry.Source, "editable", "virtual", "directory") {
			continue // part of the project itself
		}
		if component, ok := pkg(model.EcosystemPyPI, normalizePython(entry.Name), entry.Version, file, 0); ok {
			components = append(components, component)
		}
	}
	return components, nil
}

// parsePoetryLock also reads pdm.lock, which uses the same package tables.
func parsePoetryLock(file string, data []byte) ([]model.Component, error) {
	var lock struct {
		Package []struct {
			Name    string `toml:"name"`
			Version string `toml:"version"`
		} `toml:"package"`
	}
	if err := toml.Unmarshal(data, &lock); err != nil {
		return nil, err
	}
	var components []model.Component
	for _, entry := range lock.Package {
		if component, ok := pkg(model.EcosystemPyPI, normalizePython(entry.Name), entry.Version, file, 0); ok {
			components = append(components, component)
		}
	}
	return components, nil
}

func parsePipfileLock(file string, data []byte) ([]model.Component, error) {
	type section map[string]struct {
		Version string `json:"version"`
	}
	var lock struct {
		Default section `json:"default"`
		Develop section `json:"develop"`
	}
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, err
	}
	var components []model.Component
	for _, group := range []section{lock.Default, lock.Develop} {
		for name, entry := range group {
			value := strings.TrimLeft(entry.Version, "=")
			if component, ok := pkg(model.EcosystemPyPI, normalizePython(name), value, file, 0); ok {
				components = append(components, component)
			}
		}
	}
	return components, nil
}

var (
	requirementLine = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(.*)$`)
	pinnedVersion   = regexp.MustCompile(`^={2,3}\s*([^\s,;#*]+)\s*$`)
)

func parseRequirements(file string, data []byte) ([]model.Component, error) {
	var components []model.Component
	for number, line := range strings.Split(string(data), "\n") {
		line, _, _ = strings.Cut(line, " #")
		line, _, _ = strings.Cut(line, ";") // environment markers
		line, _, _ = strings.Cut(line, " --")
		line = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(line), `\`))
		match := requirementLine.FindStringSubmatch(line)
		if match == nil || strings.Contains(line, "://") || strings.HasPrefix(match[2], "@") {
			continue // a comment, an option, a URL or a local path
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

var pythonSeparators = regexp.MustCompile(`[-_.]+`)

// normalizePython applies PEP 503, so Foo_Bar and foo-bar are one package.
func normalizePython(name string) string {
	return strings.ToLower(pythonSeparators.ReplaceAllString(name, "-"))
}

func hasAnyKey(values map[string]any, keys ...string) bool {
	for _, key := range keys {
		if _, ok := values[key]; ok {
			return true
		}
	}
	return false
}
