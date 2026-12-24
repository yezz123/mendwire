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
	for _, target := range plan.Targets {
		if !slices.Contains(after.Files, target.Path) {
			return Outcome{}, fmt.Errorf("%s is gone after the update", target.Path)
		}
	}
	outcome := Outcome{Remaining: stillThere(plan, after), Installed: newVersions(plan, before, after), Files: effects(plan, before, after)}
	outcome.Resolved = resolved(plan.Findings, after, outcome.Files)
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

// Effect is what an update does to its package in one file.
type Effect struct {
	// Installed lists the versions that it brings, or all of them when it only
	// removes some.
	Installed []string `json:"installed,omitempty"`
	// Gone lists the versions that it removes.
	Gone []string `json:"gone,omitempty"`
	// Left names the vulnerabilities that no version has lost although there is a
	// fix, also those that the plan is not about. The others are left out, because
	// a pull request can be public.
	Left []string `json:"left,omitempty"`
}

// newEffect compares the versions before and after an update. It lists the lowest
// ones first.
func newEffect(old, now []string) Effect {
	old, now = inOrder(old), inOrder(now)
	effect := Effect{Installed: without(now, old), Gone: without(old, now)}
	if effect.Installed == nil {
		effect.Installed = now
	}
	return effect
}

// without returns the versions that are not among the others.
func without(versions, others []string) []string {
	var rest []string
	for _, value := range versions {
		if !slices.Contains(others, value) {
			rest = append(rest, value)
		}
	}
	return rest
}

// Fixes reports whether the version of a finding goes, and the vulnerability with
// it. A version that somebody installed since then does not go, and a vulnerability
// that became known since then can need a newer version than the update brings.
// When an older version takes its place, nobody can tell, so that counts as a fix.
func (e Effect) Fixes(finding model.Finding) bool {
	old, ids := finding.Component.Version, append(finding.Advisory.FormerIDs(), finding.Advisory.ID)
	if !slices.Contains(e.Gone, old) || slices.ContainsFunc(ids, func(id string) bool { return slices.Contains(e.Left, id) }) {
		return false
	}
	next := successor(old, e.Installed)
	return next == "" || version.Compare(next, old) < 0 || version.Compare(finding.FixedVersion, next) <= 0
}

// effects returns what an update did to each file of its plan.
func effects(plan Plan, before, after scan.Result) map[string]Effect {
	files := map[string]Effect{}
	old, now := plan.inUse(before), plan.inUse(after)
	for _, target := range plan.Targets {
		files[target.Path] = newEffect(old[target.Path], now[target.Path])
	}
	fixable := map[string]bool{}
	for _, finding := range before.Findings {
		if scan.HasUpdate(finding) {
			fixable[identity(finding)] = true
		}
	}
	for _, finding := range resolved(before.Findings, after, files) {
		delete(fixable, identity(finding))
	}
	for _, finding := range after.Findings {
		id, path := finding.Advisory.ID, finding.Component.Path
		effect, changed := files[path]
		if changed && plan.isAbout(finding.Component) && fixable[identity(finding)] && !slices.Contains(effect.Left, id) {
			effect.Left = append(effect.Left, id)
			files[path] = effect
		}
	}
	return files
}

// resolved returns those findings that are gone after an update. One is still
// there when the version that took the place of the old one has the vulnerability
// too.
func resolved(findings []model.Finding, after scan.Result, files map[string]Effect) []model.Finding {
	at := func(finding model.Finding, version string) string { return identity(finding) + "\x00" + version }
	left := map[string]bool{}
	for _, finding := range after.Findings {
		left[at(finding, finding.Component.Version)] = true
	}
	var gone []model.Finding
	for _, finding := range findings {
		old := finding.Component
		next := successor(old.Version, files[old.Path].Installed)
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

// newVersions lists the versions that an update brought to all files of its plan
// together, or all of them when it only removed some.
func newVersions(plan Plan, before, after scan.Result) []string {
	together := func(result scan.Result) []string {
		var versions []string
		files := plan.inUse(result)
		for _, target := range plan.Targets {
			versions = append(versions, files[target.Path]...)
		}
		return versions
	}
	return newEffect(together(before), together(after)).Installed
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
