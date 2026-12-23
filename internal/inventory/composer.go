package inventory

import (
	"encoding/json"

	"github.com/yezz123/mendwire/internal/model"
)

func parseComposerLock(file string, data []byte) ([]model.Component, error) {
	type entry struct {
		Name    string `json:"name"`
		Version string `json:"version"`
		Dist    struct {
			Type string `json:"type"`
		} `json:"dist"`
	}
	var lock struct {
		Packages    []entry `json:"packages"`
		PackagesDev []entry `json:"packages-dev"`
	}
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, err
	}
	var components []model.Component
	add := func(entries []entry, scope model.Scope) {
		for _, item := range entries {
			if item.Dist.Type == "path" {
				continue // part of the project itself
			}
			if component, ok := pkg(model.EcosystemPackagist, item.Name, item.Version, file, 0); ok {
				component.Scope = scope
				components = append(components, component)
			}
		}
	}
	add(lock.Packages, model.ScopeRuntime)
	add(lock.PackagesDev, model.ScopeDevelopment)
	return components, nil
}
