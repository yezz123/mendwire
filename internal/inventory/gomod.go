package inventory

import (
	goversion "go/version"
	"os"
	"path"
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

// reportIndirect adds a notice for each go.mod that leaves out packages which
// only other packages need. Go lists all of them since version 1.17, and takes a
// file without a go line for an older one.
func (r *Result) reportIndirect(root *os.Root) {
	for _, name := range r.Files {
		if path.Base(name) != "go.mod" || !leavesOutIndirect(root, name) {
			continue
		}
		r.Notices = append(r.Notices, model.Notice{
			Title:  "Some indirect dependencies were not checked",
			Detail: name + " is for Go 1.16 or older and does not list all of them. To add them, run: go mod tidy -go=1.17",
			Path:   name,
		})
	}
}

func leavesOutIndirect(root *os.Root, name string) bool {
	data, _ := readFile(root, name) // it could be read before
	mod, err := modfile.Parse(name, data, nil)
	return err == nil && len(mod.Require) > 0 && (mod.Go == nil || goversion.Compare("go"+mod.Go.Version, "go1.17") < 0)
}
