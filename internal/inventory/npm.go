package inventory

import (
	"encoding/json"
	"strings"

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
func parsePackageLock(file string, data []byte) ([]model.Component, error) {
	var lock packageLock
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, err
	}
	var components []model.Component
	for location, entry := range lock.Packages {
		_, name, installed := strings.CutLast(location, "node_modules/")
		if !installed || entry.Link {
			continue // the project itself, or a workspace
		}
		if entry.Name != "" {
			name = entry.Name // installed under an alias
		}
		if component, ok := pkg(model.EcosystemNPM, name, entry.Version, file, 0); ok {
			component.Scope = scopeOf(entry.Dev)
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
				name, value, _ = strings.CutLast(alias, "@")
			}
			if component, ok := pkg(model.EcosystemNPM, name, value, file, 0); ok {
				component.Scope = scopeOf(entry.Dev)
				components = append(components, component)
			}
			visit(entry.Dependencies)
		}
	}
	visit(lock.Dependencies)
	return components, nil
}
