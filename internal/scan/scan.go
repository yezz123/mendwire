// Package scan combines an inventory with the advisory sources into one list
// of findings.
package scan

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/glob"
	"github.com/yezz123/mendwire/internal/inventory"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/source"
)

// Engine asks every source about an inventory.
type Engine struct {
	Sources []source.Source
	// Enrichers add what other feeds know to the merged findings.
	Enrichers []source.Enricher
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

// Failing returns the findings that count against a check: those at or above
// the threshold, those nobody has rated, and those with a Zero Wire briefing.
func (r Result) Failing(threshold model.Severity, ignoreUnfixed bool) []model.Finding {
	var failing []model.Finding
	for _, finding := range r.Findings {
		severity := finding.Advisory.Severity
		urgent := severity >= threshold || severity == model.SeverityUnknown || finding.Advisory.Briefing != ""
		if urgent && (finding.FixedVersion != "" || !ignoreUnfixed) {
			failing = append(failing, finding)
		}
	}
	return failing
}

// Scan checks the inventory. A source that fails is recorded as a problem and
// does not stop the others.
func (e *Engine) Scan(ctx context.Context, found inventory.Result) Result {
	now := time.Now
	if e.Now != nil {
		now = e.Now
	}
	result := Result{
		ScannedAt: now().UTC(),
		Files:     found.Files,
		Notices:   slices.Clone(found.Notices),
		Problems:  slices.Clone(found.Problems),
	}
	var components []model.Component
	for _, component := range found.Components {
		if component.Kind == model.KindPackage && glob.MatchAny(e.PrivatePackages, component.Name) {
			result.Private++
			continue
		}
		components = append(components, component)
	}
	result.Components, result.Found = len(components), components

	answers := make([]source.Result, len(e.Sources))
	failures := make([]error, len(e.Sources))
	if len(components) > 0 {
		var wait sync.WaitGroup
		for i, feed := range e.Sources {
			wait.Go(func() { answers[i], failures[i] = feed.Find(ctx, components) })
		}
		wait.Wait()
	}

	var matches []source.Match
	briefings := map[string]string{}
	for i, feed := range e.Sources {
		if failures[i] != nil {
			result.Problems = append(result.Problems, fmt.Sprintf("%s: %v", feed.Name(), failures[i]))
		}
		matches = append(matches, answers[i].Matches...)
		result.Notices = append(result.Notices, answers[i].Notices...)
		for id, url := range answers[i].Briefings {
			briefings[id] = url
		}
	}

	findings := Merge(matches, briefings)
	if len(findings) > 0 {
		for _, enricher := range e.Enrichers {
			if err := enricher.Enrich(ctx, findings); err != nil {
				result.Gaps = append(result.Gaps, fmt.Sprintf("%s: %v", enricher.Name(), err))
			}
		}
	}
	result.Notices = openNotices(result.Notices, findings)
	for _, finding := range findings {
		index := slices.IndexFunc(e.Ignore, func(entry config.Ignore) bool { return entry.Matches(finding, now()) })
		if index >= 0 {
			result.Ignored = append(result.Ignored, Ignored{finding, e.Ignore[index].Reason})
			continue
		}
		result.Findings = append(result.Findings, finding)
	}
	return result
}

// openNotices drops duplicates and notices about advisories that turned out to
// be confirmed findings. One runtime often shows up in several files, so the
// path does not make a notice different.
func openNotices(notices []model.Notice, findings []model.Finding) []model.Notice {
	confirmed := map[string]bool{}
	for _, finding := range findings {
		for _, id := range finding.Advisory.IDs() {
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
