// Package scan combines an inventory with the advisory sources into one list
// of findings.
package scan

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/inventory"
	"github.com/yezz123/mendwire/internal/model"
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
	ScannedAt  time.Time       `json:"scanned_at"`
	Files      []string        `json:"files"`
	Components int             `json:"components"`
	Findings   []model.Finding `json:"findings"`
	Ignored    []Ignored       `json:"ignored,omitempty"`
	Notices    []model.Notice  `json:"notices,omitempty"`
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
	// Found holds the components that were checked. It is not saved.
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
	of := func(finding model.Finding) key {
		return key{finding.Advisory.ID, finding.Component.Ecosystem, finding.Component.Name}
	}
	known := map[key]bool{}
	for _, finding := range older.Findings {
		known[of(finding)] = true
	}
	all := len(r.Findings)
	r.Findings = slices.DeleteFunc(slices.Clone(r.Findings), func(finding model.Finding) bool { return known[of(finding)] })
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

// private reports whether nobody outside may hear of the component.
func (e *Engine) private(component model.Component) bool {
	return component.Kind == model.KindPackage && component.Named(e.PrivatePackages...)
}

// Scan checks the inventory. A source that fails is recorded as a problem and
// does not stop the others. An enricher that fails is recorded as a gap.
func (e *Engine) Scan(ctx context.Context, found inventory.Result) Result {
	now := time.Now()
	if e.Now != nil {
		now = e.Now()
	}
	result := Result{
		ScannedAt: now.UTC(),
		Files:     found.Files,
		Notices:   slices.Clone(found.Notices),
		Problems:  slices.Clone(found.Problems),
	}
	var components []model.Component
	for _, component := range found.Components {
		if e.private(component) {
			result.Private++
			continue
		}
		components = append(components, component)
	}
	result.Components, result.Found = len(components), components

	feeds := slices.Clone(e.Reports)
	if len(components) > 0 {
		feeds = append(slices.Clone(e.Sources), e.Reports...)
	}
	answers := make([]source.Result, len(feeds))
	failures := make([]error, len(feeds))
	var wait sync.WaitGroup
	for i, feed := range feeds {
		wait.Go(func() { answers[i], failures[i] = feed.Find(ctx, components) })
	}
	wait.Wait()

	var matches []source.Match
	briefings := map[string]string{}
	for i, feed := range feeds {
		if failures[i] != nil {
			result.Problems = append(result.Problems, fmt.Sprintf("%s: %v", feed.Name(), failures[i]))
		}
		report := i >= len(feeds)-len(e.Reports) // reports come last
		for _, match := range answers[i].Matches {
			match.Report = match.Report || report
			matches = append(matches, match)
		}
		result.Notices = append(result.Notices, answers[i].Notices...)
		maps.Copy(briefings, answers[i].Briefings)
	}

	matches = slices.DeleteFunc(matches, func(match source.Match) bool { return e.private(match.Component) })
	findings := Merge(matches, briefings)
	if len(findings) > 0 {
		for _, enricher := range e.Enrichers {
			if err := enricher.Enrich(ctx, findings); err != nil {
				gap := fmt.Sprintf("%s: %v", enricher.Name(), err)
				result.Gaps = append(result.Gaps, gap)
				if enricher.Decides() {
					result.Undecided = append(result.Undecided, gap)
				}
			}
		}
	}
	result.Notices = openNotices(result.Notices, matches)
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

// RequiredVersion returns the version that resolves every finding that has a
// fix, or "" when none has.
func RequiredVersion(findings []model.Finding) string {
	required := ""
	for _, finding := range findings {
		compare := version.Order(finding.Component.Kind)
		if finding.FixedVersion != "" && (required == "" || compare(finding.FixedVersion, required) > 0) {
			required = finding.FixedVersion
		}
	}
	return required
}
