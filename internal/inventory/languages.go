package inventory

import (
	"encoding/json"
	"regexp"
	"strings"

	"github.com/BurntSushi/toml"
	"golang.org/x/mod/modfile"

	"github.com/yezz123/mendwire/internal/model"
)

func parseGoMod(file string, data []byte) ([]model.Component, error) {
	mod, err := modfile.Parse(file, data, nil)
	if err != nil {
		return nil, err
	}
	replaced := map[string]*modfile.Replace{}
	for _, replace := range mod.Replace {
		replaced[replace.Old.Path+"@"+replace.Old.Version] = replace
	}

	var components []model.Component
	for _, require := range mod.Require {
		name, value := require.Mod.Path, require.Mod.Version
		replace := replaced[name+"@"+value]
		if replace == nil {
			replace = replaced[name+"@"] // applies to every version
		}
		if replace != nil {
			name, value = replace.New.Path, replace.New.Version // empty for a local path
		}
		if component, ok := pkg(model.EcosystemGo, name, value, file, require.Syntax.Start.Line); ok {
			components = append(components, component)
		}
	}

	switch {
	case mod.Toolchain != nil:
		value := strings.TrimPrefix(mod.Toolchain.Name, "go")
		components = append(components, runtime("go", value, file, mod.Toolchain.Syntax.Start.Line, 3))
	case mod.Go != nil:
		// The go directive is only a minimum, so it does not say which
		// standard library the project is built with.
		component := runtime("go", mod.Go.Version, file, mod.Go.Syntax.Start.Line, 3)
		component.Floating = true
		components = append(components, component)
	}
	return components, nil
}

func parseCargoLock(file string, data []byte) ([]model.Component, error) {
	var lock struct {
		Package []struct {
			Name    string `toml:"name"`
			Version string `toml:"version"`
			Source  string `toml:"source"`
		} `toml:"package"`
	}
	if err := toml.Unmarshal(data, &lock); err != nil {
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

var gemLine = regexp.MustCompile(`^ {4}([A-Za-z0-9._-]+) \(([0-9][^)-]*)(-[^)]*)?\)\s*$`)

func parseGemfileLock(file string, data []byte) ([]model.Component, error) {
	var components []model.Component
	section := ""
	for number, line := range strings.Split(string(data), "\n") {
		if line != "" && line[0] != ' ' {
			section = strings.TrimSpace(line)
			continue
		}
		match := gemLine.FindStringSubmatch(line)
		if section != "GEM" || match == nil {
			continue
		}
		if component, ok := pkg(model.EcosystemRubyGems, match[1], match[2], file, number+1); ok {
			components = append(components, component)
		}
	}
	return components, nil
}

func parseComposerLock(file string, data []byte, production []string) ([]model.Component, error) {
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
	add(lock.PackagesDev, scopeOf(true, "require-dev", production))
	return components, nil
}
