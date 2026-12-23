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
	// Reports hold findings that other tools wrote. They are read even when
	// the inventory found nothing that Mendwire understands.
	Reports []source.Source
	// Reporters run other tools on the project and add their reports. One
	// that fails is recorded as a problem.
	Reporters []source.Reporter
	// Inspectors run tools that look for something other than vulnerable
	// versions: secrets and unsafe workflows. One that fails is recorded as a
	// problem.
	Inspectors []source.Inspector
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
	// Secrets lists where passwords and keys are in the code, never the
	// secrets themselves.
	Secrets []model.Secret `json:"secrets,omitempty"`
	// Workflows lists what is unsafe in the GitHub workflows.
	Workflows []model.Workflow `json:"workflows,omitempty"`
	// Inspected names the tools behind Secrets and Workflows that finished,
	// such as gitleaks. Only for them does an empty list mean "nothing found".
	Inspected []string `json:"inspected,omitempty"`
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

// FailingWorkflows returns the workflow findings that count against a check:
// those at or above the threshold, and those without a rating. Every secret
// counts, so Secrets has no such filter.
func (r Result) FailingWorkflows(threshold model.Severity) []model.Workflow {
	var failing []model.Workflow
	for _, workflow := range r.Workflows {
		if workflow.Severity >= threshold || workflow.Severity == model.SeverityUnknown {
			failing = append(failing, workflow)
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

	reports := slices.Clone(e.Reports)
	for _, reporter := range e.Reporters {
		if found.Dir == "" {
			result.Problems = append(result.Problems, reporter.Name()+": did not run, because it only checks a project folder")
			continue
		}
		report, err := reporter.Report(ctx, found.Dir)
		if err != nil {
			result.Problems = append(result.Problems, fmt.Sprintf("%s: %v", reporter.Name(), err))
			continue
		}
		reports = append(reports, report)
	}
	e.inspect(ctx, found, &result)
	feeds := slices.Clone(reports)
	if len(components) > 0 {
		feeds = slices.Concat(e.Sources, reports)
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
		report := i >= len(feeds)-len(reports) // reports come last
		for _, match := range answers[i].Matches {
			match.Report = match.Report || report
			matches = append(matches, match)
		}
		result.Notices = append(result.Notices, answers[i].Notices...)
		for id, url := range answers[i].Briefings {
			briefings[id] = url
		}
	}

	matches = slices.DeleteFunc(matches, func(match source.Match) bool {
		if match.Report && found.Skips(match.Component.Path) {
			return true // the other tool read a file that the inventory leaves out
		}
		return match.Component.Kind == model.KindPackage && glob.MatchAny(e.PrivatePackages, match.Component.Name)
	})
	findings := Merge(matches, briefings)
	if len(findings) > 0 {
		for _, enricher := range e.Enrichers {
			if err := enricher.Enrich(ctx, findings); err != nil {
				result.Gaps = append(result.Gaps, fmt.Sprintf("%s: %v", enricher.Name(), err))
			}
		}
	}
	result.Notices = openNotices(result.Notices, matches)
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

// inspect runs the tools that look for secrets and unsafe workflows. What they
// find in files that the inventory leaves out is dropped, as for the reports
// of other tools.
func (e *Engine) inspect(ctx context.Context, found inventory.Result, result *Result) {
	for _, inspector := range e.Inspectors {
		if found.Dir == "" {
			result.Problems = append(result.Problems, inspector.Name()+": did not run, because it only checks a project folder")
			continue
		}
		inspection, err := inspector.Inspect(ctx, found.Dir)
		if err != nil {
			result.Problems = append(result.Problems, fmt.Sprintf("%s: %v", inspector.Name(), err))
			continue
		}
		result.Inspected = append(result.Inspected, inspector.Name())
		for _, secret := range inspection.Secrets {
			if !found.Skips(secret.Path) {
				result.Secrets = append(result.Secrets, secret)
			}
		}
		for _, workflow := range inspection.Workflows {
			if !found.Skips(workflow.Path) {
				result.Workflows = append(result.Workflows, workflow)
			}
		}
	}
	slices.SortFunc(result.Secrets, model.CompareSecrets)
	slices.SortFunc(result.Workflows, model.CompareWorkflows)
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
