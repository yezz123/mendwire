package inventory

import (
	"cmp"
	"encoding/json"
	"net/url"
	"path"
	"regexp"
	"strings"

	"github.com/yezz123/mendwire/internal/model"
)

type packageLock struct {
	// Packages is used by lockfile versions 2 and 3.
	Packages map[string]struct {
		Name     string          `json:"name"`
		Version  string          `json:"version"`
		Resolved json.RawMessage `json:"resolved"`
		Link     bool            `json:"link"`
		Dev      bool            `json:"dev"`
	} `json:"packages"`
	// Dependencies is used by version 1.
	Dependencies map[string]packageLockDependency `json:"dependencies"`
}

type packageLockDependency struct {
	Version      string                           `json:"version"`
	Resolved     json.RawMessage                  `json:"resolved"` // can be false for a package inside another one
	Dev          bool                             `json:"dev"`
	Dependencies map[string]packageLockDependency `json:"dependencies"`
}

// parsePackageLock takes the scope from npm, which marks with "dev" what only
// development packages need. With "devOptional" it can also be in production.
func parsePackageLock(file string, data []byte) ([]model.Component, error) {
	var lock packageLock
	if err := decodeJSON(data, &lock); err != nil {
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
		name, value := downloaded(jsonText(entry.Resolved), name, entry.Version)
		if component, ok := pkg(model.EcosystemNPM, name, value, file, 0); ok {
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
			name, value = downloaded(jsonText(entry.Resolved), name, value)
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

var (
	// npmArchive matches the path of a release in a registry, such as
	// /@babel/core/-/core-7.8.4.tgz. Some registries write the scope twice.
	npmArchive = regexp.MustCompile(`/((?:@[^/]+/)?([^/]+))/-/(?:@[^/]+/)?([^/]+)\.tgz$`)
	npmRelease = regexp.MustCompile(`^\d+\.\d+\.\d+([-+].*)?$`)
)

// downloaded returns the release behind an address in a lockfile. npm installs
// it without a look at the name and the version in the same entry, so an old
// release could hide behind a new number. These two count only when the address
// has another form, such as that of a Git repository.
func downloaded(address, name, version string) (string, string) {
	link, err := url.Parse(cmp.Or(address, version)) // a version can be an address itself
	if err != nil {
		return name, version
	}
	match := npmArchive.FindStringSubmatch(path.Clean(link.Path))
	if match == nil {
		return name, version
	}
	release := strings.TrimPrefix(match[3], match[2]+"-")
	if !npmRelease.MatchString(release) {
		return name, version
	}
	return match[1], release
}
