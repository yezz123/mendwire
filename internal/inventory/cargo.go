package inventory

import "github.com/yezz123/mendwire/internal/model"

func parseCargoLock(file string, data []byte) ([]model.Component, error) {
	var lock struct {
		Package []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			Source  string `json:"source"`
		} `json:"package"`
	}
	if err := decodeTOML(data, &lock); err != nil {
		return nil, err
	}
	var components []model.Component
	for _, entry := range lock.Package {
		if entry.Source == "" {
			continue // part of the workspace
		}
		if component, ok := pkg(model.EcosystemCrates, entry.Name, entry.Version, file, 0); ok {
			components = append(components, component)
		}
	}
	return components, nil
}
