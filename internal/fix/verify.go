package fix

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/scan"
	"github.com/yezz123/mendwire/internal/version"
)

// Verify scans the project and compares the result with the one from before
// the update.
func (f *Fixer) Verify(ctx context.Context, dir string, plan Plan, before scan.Result) (Outcome, error) {
	after, err := f.scan(ctx, dir)
	if err != nil {
		return Outcome{}, err
	}
	var files []string
	for _, target := range plan.Targets {
		if !slices.Contains(after.Files, target.Path) {
			return Outcome{}, fmt.Errorf("%s is gone after the update", target.Path)
		}
		files = append(files, target.Path)
	}
	outcome := Outcome{
		Resolved: resolved(plan, before, after), Remaining: stillThere(plan, after),
		Installed: newVersions(plan, before, after, files...),
	}
	existing := map[string]bool{}
	for _, finding := range before.Findings {
		existing[identity(finding)] = true
	}
	for _, finding := range after.Findings {
		if !existing[identity(finding)] {
			outcome.Introduced = append(outcome.Introduced, finding)
		}
	}
	switch {
	case len(outcome.Remaining) == 0:
		outcome.Status = StatusFixed
	case len(outcome.Resolved) > 0 && len(outcome.Remaining) < len(plan.Findings):
		outcome.Status = StatusPartial
	default:
		outcome.Status = StatusFailed
	}
	if len(outcome.Remaining) > 0 {
		outcome.Detail = "still vulnerable: " + locations(outcome.Remaining)
	}
	return outcome, nil
}

// stillThere returns the plan's findings that a later scan still reports, at
// any version.
func stillThere(plan Plan, after scan.Result) []model.Finding {
	wanted := map[string]bool{}
	for _, finding := range plan.Findings {
		wanted[identity(finding)] = true
	}
	var left []model.Finding
	for _, finding := range after.Findings {
		if wanted[identity(finding)] {
			left = append(left, finding)
		}
	}
	return left
}

// resolved returns the plan's findings that are gone. One is still there when
// the version that took the place of the old one has the vulnerability too.
func resolved(plan Plan, before, after scan.Result) []model.Finding {
	at := func(finding model.Finding, version string) string { return identity(finding) + "\x00" + version }
	left := map[string]bool{}
	for _, finding := range stillThere(plan, after) {
		left[at(finding, finding.Component.Version)] = true
	}
	installed := map[string][]string{} // in each file
	for _, target := range plan.Targets {
		installed[target.Path] = newVersions(plan, before, after, target.Path)
	}
	var gone []model.Finding
	for _, finding := range plan.Findings {
		old := finding.Component
		next := successor(old.Version, installed[old.Path])
		if !left[at(finding, old.Version)] && !left[at(finding, next)] {
			gone = append(gone, finding)
		}
	}
	return gone
}

// successor returns the version that took the place of an old one: the next
// higher one, or the highest if all are lower.
func successor(old string, installed []string) string {
	for _, value := range installed { // the lowest first
		if version.Compare(value, old) > 0 {
			return value
		}
	}
	if len(installed) == 0 {
		return ""
	}
	return installed[len(installed)-1]
}

// newVersions lists the versions that an update brought, or all of them when it
// only removed some.
func newVersions(plan Plan, before, after scan.Result, files ...string) []string {
	old, all := plan.inUse(before, files...), plan.inUse(after, files...)
	added := slices.DeleteFunc(slices.Clone(all), func(value string) bool { return slices.Contains(old, value) })
	if len(added) == 0 {
		return all
	}
	return added
}

// identity names a finding independently of the installed version.
func identity(finding model.Finding) string {
	component := finding.Component
	return strings.Join([]string{component.Ecosystem, component.Name, component.Path, finding.Advisory.ID}, "\x00")
}

// locations lists what is installed where, such as "1.0 in uv.lock".
func locations(findings []model.Finding) string {
	var all []string
	for _, finding := range findings {
		all = append(all, finding.Component.Version+" in "+finding.Component.Path)
	}
	slices.Sort(all)
	return strings.Join(slices.Compact(all), ", ")
}
