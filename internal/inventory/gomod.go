package inventory

import (
	"strings"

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
