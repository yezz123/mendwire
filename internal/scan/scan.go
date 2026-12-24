// Package scan combines an inventory with the advisory sources into one list
// of findings.
package scan

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/inventory"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/parallel"
	"github.com/yezz123/mendwire/internal/source"
	"github.com/yezz123/mendwire/internal/version"
)

// Engine asks every source about an inventory.
type Engine struct {
	Sources []source.Source
	// Enrichers add what other feeds know to the merged findings.
	Enrichers []source.Enricher
	// Reports hold findings that other tools wrote. They are read even when
	// the inventory found nothing that Mendwire understands.
	Reports []source.Source
	// PrivatePackages are left out before any request is made.
	PrivatePackages []string
	Ignore          []config.Ignore
	// Now is the time used for expiring ignore entries. It defaults to
	// time.Now.
	Now func() time.Time
}

// Result is the outcome of one scan.
type Result struct {
	ScannedAt time.Time `json:"scanned_at"`
	Files     []string  `json:"files"`
	// Components counts what was checked. Without an exact version, a component
	// gets a notice instead.
	Components int `json:"components"`
	// Reports counts the reports of other tools that were read.
	Reports  int             `json:"reports,omitempty"`
	Findings []model.Finding `json:"findings"`
	Ignored  []Ignored       `json:"ignored,omitempty"`
	Notices  []model.Notice  `json:"notices,omitempty"`
	// Problems lists what could not be read or answered. A result with
	// problems is incomplete, and having no findings does not make it clean.
	Problems []string `json:"problems,omitempty"`
	// Gaps lists what could not be added to the findings, such as whether
	// attackers use them. The findings themselves are complete.
	Gaps []string `json:"gaps,omitempty"`
	// Undecided lists the gaps that can change whether a check passes, such as
	// an unread list of the vulnerabilities that attackers use. They are in
	// Gaps too, and they do not stop updates.
	Undecided []string `json:"undecided,omitempty"`
	// Known counts findings that Without left out.
	Known int `json:"known,omitempty"`
	// Private counts components that were not checked because they match
	// private_packages.
	Private int `json:"private,omitempty"`
	// Found holds all components that are not private. It is not saved.
	Found []model.Component `json:"-"`
}

// Ignored is a finding that the configuration accepts.
type Ignored struct {
	model.Finding
	Reason string `json:"reason"`
}

// Complete reports whether every file was read and every source answered.
func (r Result) Complete() bool { return len(r.Problems) == 0 }

// Decided reports whether the result is enough to pass or fail a check: it is
// complete, and no gap can change which findings count.
func (r Result) Decided() bool { return r.Complete() && len(r.Undecided) == 0 }

// Unsure returns the gaps that can change which findings count. There are none
// when nothing can count, whatever a missing list says.
func (r Result) Unsure(ignoreUnfixed bool) []string {
	if len(r.Failing(model.SeverityUnknown, ignoreUnfixed)) == 0 {
		return nil
	}
	return r.Undecided
}

// Failing returns the findings that count against a check: those at or above
// the threshold, those nobody has rated, those with a Zero Wire briefing, and
// those that attackers are known to use.
func (r Result) Failing(threshold model.Severity, ignoreUnfixed bool) []model.Finding {
	var failing []model.Finding
	for _, finding := range r.Findings {
		advisory := finding.Advisory
		urgent := advisory.Severity >= threshold || advisory.Severity == model.SeverityUnknown || advisory.Briefing != "" || advisory.Exploited != nil
		if urgent && (finding.FixedVersion != "" || !ignoreUnfixed) {
			failing = append(failing, finding)
		}
	}
	return failing
}

// Severities counts the findings of each severity.
func (r Result) Severities() map[model.Severity]int {
	counts := map[model.Severity]int{}
	for _, finding := range r.Findings {
		counts[finding.Advisory.Severity]++
	}
	return counts
}

// Without returns the result without the findings that an older version of the
// project has too. A vulnerability counts as known when the same package had it,
// whatever its version or file was: a change that only moves it adds nothing.
// Problems with the older version are kept when something is left, because it
// could be known then. A change that repairs a broken lockfile can pass.
func (r Result) Without(older Result) Result {
	type key struct{ advisory, ecosystem, name string }
	keys := func(finding model.Finding) (all []key) { // two sources can name a vulnerability differently
		for _, id := range finding.Advisory.IDs() {
			all = append(all, key{id, finding.Component.Ecosystem, finding.Component.Name})
		}
		return all
	}
	known := map[key]bool{}
	for _, finding := range older.Findings {
		for _, k := range keys(finding) {
			known[k] = true
		}
	}
	all := len(r.Findings)
	r.Findings = slices.DeleteFunc(slices.Clone(r.Findings), func(finding model.Finding) bool {
		return slices.ContainsFunc(keys(finding), func(k key) bool { return known[k] })
	})
	r.Known = all - len(r.Findings)
	if len(r.Findings) == 0 {
		r.Undecided = nil // nothing is left that a gap could make count
		return r
	}
	for _, problem := range older.Problems {
		if problem = "baseline: " + problem; !slices.Contains(r.Problems, problem) {
			r.Problems = append(slices.Clone(r.Problems), problem)
		}
	}
	return r
}

// Scan checks the inventory. A source that fails is recorded as a problem and
// does not stop the others. An enricher that fails is recorded as a gap.
func (e *Engine) Scan(ctx context.Context, found inventory.Result) Result {
	now := time.Now()
	if e.Now != nil {
		now = e.Now()
	}
	components := slices.DeleteFunc(slices.Clone(found.Components), e.private)
	known, problems := e.ask(ctx, components)
	findings := merge(known.Matches, known.Briefings)
	gaps, undecided := e.enrich(ctx, findings)

	result := Result{
		ScannedAt: now.UTC(),
		Files:     found.Files,
		Reports:   len(e.Reports),
		Notices:   openNotices(slices.Concat(found.Notices, known.Notices), known.Matches),
		Problems:  slices.Concat(found.Problems, problems),
		Gaps:      gaps,
		Undecided: undecided,
		Private:   len(found.Components) - len(components),
		Found:     components,
	}
	for _, component := range components {
		if !component.Floating {
			result.Components++
		}
	}
	for _, finding := range findings {
		index := slices.IndexFunc(e.Ignore, func(entry config.Ignore) bool { return entry.Matches(finding, now) })
		if index >= 0 {
			result.Ignored = append(result.Ignored, Ignored{finding, e.Ignore[index].Reason})
			continue
		}
		result.Findings = append(result.Findings, finding)
	}
	if len(result.Findings) == 0 {
		result.Undecided = nil // nothing is left that a gap could make count
	}
	return result
}

// private reports whether nobody outside may hear of the component.
func (e *Engine) private(component model.Component) bool {
	return component.Kind == model.KindPackage && component.Named(e.PrivatePackages...)
}

// ask puts the components to all sources at the same time. It returns what they
// know together, and the problems of those that failed.
func (e *Engine) ask(ctx context.Context, components []model.Component) (known source.Result, problems []string) {
	sources := e.Reports
	if len(components) > 0 {
		sources = slices.Concat(e.Sources, e.Reports)
	}
	answers := make([]source.Result, len(sources))
	failures := make([]error, len(sources))
	_ = parallel.Run(ctx, len(sources), len(sources), func(ctx context.Context, i int) error {
		answers[i], failures[i] = sources[i].Find(ctx, components)
		return nil // one source that fails does not stop the others
	})

	known.Briefings = map[string]string{}
	firstReport := len(sources) - len(e.Reports)
	for i, answer := range answers {
		if failures[i] != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", sources[i].Name(), failures[i]))
		}
		for _, match := range answer.Matches {
			if e.private(match.Component) { // a report can name what the inventory did not find
				continue
			}
			match.Report = i >= firstReport
			known.Matches = append(known.Matches, match)
		}
		known.Notices = append(known.Notices, answer.Notices...)
		maps.Copy(known.Briefings, answer.Briefings)
	}
	return known, problems
}

// enrich lets every enricher add to the findings. It returns the gaps that the
// failed ones leave, and which of them can change whether a check passes.
func (e *Engine) enrich(ctx context.Context, findings []model.Finding) (gaps, undecided []string) {
	if len(findings) == 0 {
		return nil, nil
	}
	for _, enricher := range e.Enrichers {
		err := enricher.Enrich(ctx, findings)
		if err == nil {
			continue
		}
		gap := fmt.Sprintf("%s: %v", enricher.Name(), err)
		gaps = append(gaps, gap)
		if enricher.Decides() {
			undecided = append(undecided, gap)
		}
	}
	return gaps, undecided
}

// openNotices drops duplicates and notices about advisories that a feed
// confirmed. A report from another tool confirms nothing here. One runtime
// often shows up in several files, so the path does not make a notice
// different.
func openNotices(notices []model.Notice, matches []source.Match) []model.Notice {
	confirmed := map[string]bool{}
	for _, match := range matches {
		if match.Report {
			continue
		}
		for _, id := range match.Advisory.IDs() {
			confirmed[id] = true
		}
	}
	seen := map[string]bool{}
	return slices.DeleteFunc(notices, func(notice model.Notice) bool {
		key := notice.Title + "\x00" + notice.Detail
		repeated := seen[key]
		seen[key] = true
		return repeated || slices.ContainsFunc(notice.Advisories, func(id string) bool { return confirmed[id] })
	})
}

// HasUpdate reports whether a newer version fixes a finding. Trivy names the fix
// of an older release line when the installed one has none, and going back to
// that is no update.
func HasUpdate(finding model.Finding) bool {
	return version.NearestFix(finding.Component, []string{finding.FixedVersion}) != ""
}

// RequiredVersion returns the version that resolves every finding that has an
// update, or "" when none has.
func RequiredVersion(findings []model.Finding) string {
	required := ""
	for _, finding := range findings {
		compare := version.Order(finding.Component)
		if HasUpdate(finding) && (required == "" || compare(finding.FixedVersion, required) > 0) {
			required = finding.FixedVersion
		}
	}
	return required
}
