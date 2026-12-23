package cli

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/inventory"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/scan"
)

// The commands fix and triage work on what a check finds in one project.

// checkProject checks the project in dir. A check that could not finish is an
// error, because half of the truth is not enough to work with.
func checkProject(ctx context.Context, engine *scan.Engine, dir string, options inventory.Options) (scan.Result, error) {
	found, err := inventory.Project(dir, options)
	if err != nil {
		return scan.Result{}, err
	}
	result := engine.Scan(ctx, found)
	if !result.Complete() {
		return result, fmt.Errorf("the check is incomplete: %s", strings.Join(result.Problems, "; "))
	}
	return result, nil
}

// checkNames refuses a package that the project does not have. The name is
// probably a mistake, and "nothing found" would be a wrong answer to it.
func checkNames(names []string, components []model.Component) error {
	for _, name := range names {
		if !slices.ContainsFunc(components, func(component model.Component) bool { return sameName(name, component.Name) }) {
			return fmt.Errorf("%s is not among the packages and runtimes that were checked", name)
		}
	}
	return nil
}

// sameName compares package names the way people write them: "PyYAML" and
// "pyyaml", or "typing_extensions" and "typing-extensions".
func sameName(a, b string) bool {
	plain := strings.NewReplacer("_", "-", ".", "-")
	return strings.EqualFold(plain.Replace(a), plain.Replace(b))
}

// hasID reports whether a finding goes by an ID, which may be another name for
// the same vulnerability.
func hasID(finding model.Finding, id string) bool {
	return slices.ContainsFunc(finding.Advisory.IDs(), func(known string) bool { return strings.EqualFold(known, id) })
}
