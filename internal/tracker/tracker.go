// Package tracker keeps one issue for each vulnerability that needs attention,
// listing every project it affects, and summarises progress each week.
package tracker

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/marker"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/publish"
	"github.com/yezz123/mendwire/internal/report"
)

const (
	issueLabel  = "mendwire"
	digestLabel = "mendwire-digest"
	labelColor  = "0e6b5c"
)

// Tracker reads and writes issues in one repository.
type Tracker struct {
	GitHub *github.Client
	Config config.Config
	Log    *slog.Logger
	Now    func() time.Time
}

// record is the state of one vulnerability, kept in its issue.
type record struct {
	ID        string         `json:"id"`
	Severity  model.Severity `json:"severity"`
	Summary   string         `json:"summary"`
	URL       string         `json:"url,omitempty"`
	Briefing  string         `json:"briefing,omitempty"`
	Published time.Time      `json:"published,omitzero"`
	Projects  []project      `json:"projects"`
}

// project is one repository affected by a vulnerability.
type project struct {
	Repository  string    `json:"repository"`
	Component   string    `json:"component"`
	Path        string    `json:"path"`
	Fixed       string    `json:"fixed,omitempty"`
	FirstSeen   time.Time `json:"first_seen"`
	ResolvedAt  time.Time `json:"resolved_at,omitzero"`
	PullRequest string    `json:"pull_request,omitempty"`
}

func (r record) open() bool {
	return slices.ContainsFunc(r.Projects, func(p project) bool { return p.ResolvedAt.IsZero() })
}

// Summary counts what Sync did.
type Summary struct {
	Created, Updated, Closed int
	// Waiting counts vulnerabilities without an issue because of the limit.
	Waiting int
}

// Check makes sure the tracker cannot reveal which projects are vulnerable.
func (t *Tracker) Check(ctx context.Context) error {
	repository, err := t.GitHub.Repository(ctx, t.Config.Tracker.Repository)
	if err != nil {
		return err
	}
	if !repository.Private && !t.Config.Tracker.AllowPublic {
		return fmt.Errorf("%s is public, so its issues would show everyone which projects are vulnerable; use a private repository or set tracker.allow_public", repository.FullName)
	}
	return nil
}

// Sync brings the issues in line with the results of a run.
func (t *Tracker) Sync(ctx context.Context, results bundle.Bundle, published []publish.Result) (Summary, error) {
	var summary Summary
	if err := t.Check(ctx); err != nil {
		return summary, err
	}
	name := t.Config.Tracker.Repository
	if err := t.GitHub.EnsureLabel(ctx, name, issueLabel, labelColor, "A vulnerability tracked by Mendwire"); err != nil {
		return summary, err
	}
	issues, err := t.GitHub.Issues(ctx, name, issueLabel)
	if err != nil {
		return summary, err
	}
	known := map[string]github.Issue{}
	records := map[string]*record{}
	for _, issue := range issues {
		var state record
		if marker.Read(issue.Body, &state) && state.ID != "" && records[state.ID] == nil {
			known[state.ID], records[state.ID] = issue, &state
		}
	}

	order := t.merge(records, results, published)
	var problems []error
	for _, id := range order {
		state := records[id]
		issue, exists := known[id]
		text, err := render(*state)
		if err != nil {
			return summary, err
		}
		change := github.IssueChange{Title: issueTitle(*state), Body: text}
		switch {
		case !exists && !state.open():
			continue
		case !exists && summary.Created >= t.Config.Tracker.NewIssues:
			summary.Waiting++
			continue
		case !exists:
			_, err = t.GitHub.CreateIssue(ctx, name, change.Title, change.Body, []string{issueLabel})
			summary.Created++
		case issue.State == "open" && !state.open():
			change.State, change.StateReason = "closed", "completed"
			err = t.GitHub.UpdateIssue(ctx, name, issue.Number, change)
			summary.Closed++
		case issue.State != "open" && state.open() && t.reappeared(*state, issue):
			change.State = "open"
			err = t.GitHub.UpdateIssue(ctx, name, issue.Number, change)
			summary.Updated++
		case strings.TrimSpace(strings.ReplaceAll(issue.Body, "\r\n", "\n")) != strings.TrimSpace(text):
			err = t.GitHub.UpdateIssue(ctx, name, issue.Number, change)
			summary.Updated++
		}
		if err != nil {
			problems = append(problems, fmt.Errorf("%s: %w", id, err))
		}
	}
	return summary, errors.Join(problems...)
}

// reappeared reports whether a project became affected after the issue was
// closed. An issue that a person closed earlier stays closed.
func (t *Tracker) reappeared(state record, issue github.Issue) bool {
	return issue.ClosedAt == nil || slices.ContainsFunc(state.Projects, func(p project) bool {
		return p.ResolvedAt.IsZero() && p.FirstSeen.After(*issue.ClosedAt)
	})
}

// merge updates the records with new results and returns the IDs in the order
// to handle them. Projects that could not be checked keep their state.
func (t *Tracker) merge(records map[string]*record, results bundle.Bundle, published []publish.Result) []string {
	now := t.Now().UTC().Truncate(time.Second)
	var order []string
	pullRequests := map[string]string{}
	for _, result := range published {
		if result.URL != "" {
			pullRequests[result.Repository+"\x00"+result.Ecosystem+"\x00"+result.Package] = result.URL
		}
	}

	type entry struct {
		finding    model.Finding
		repository string
	}
	var current []entry
	for _, repository := range results.Repositories {
		if repository.Error != "" || !repository.Scan.Complete() {
			continue
		}
		present := map[string]bool{}
		for _, finding := range repository.Scan.Findings {
			present[finding.Advisory.ID] = true
		}
		for _, state := range records {
			for i := range state.Projects {
				if p := &state.Projects[i]; p.Repository == repository.Name && !present[state.ID] && p.ResolvedAt.IsZero() {
					p.ResolvedAt = now
				}
			}
		}
		for _, finding := range repository.Scan.Failing(t.Config.Threshold(), t.Config.IgnoreUnfixed) {
			current = append(current, entry{finding, repository.Name})
		}
	}
	slices.SortStableFunc(current, func(a, b entry) int { return model.CompareFindings(a.finding, b.finding) })

	for _, item := range current {
		advisory, component := item.finding.Advisory, item.finding.Component
		state := records[advisory.ID]
		if state == nil {
			state = &record{ID: advisory.ID}
			records[advisory.ID] = state
		}
		if !slices.Contains(order, advisory.ID) {
			order = append(order, advisory.ID)
		}
		state.Severity, state.Summary, state.URL = advisory.Severity, advisory.Summary, advisory.URL
		state.Briefing, state.Published = advisory.Briefing, advisory.Published
		index := slices.IndexFunc(state.Projects, func(p project) bool {
			return p.Repository == item.repository && p.Path == component.Path && nameOf(p.Component) == component.Name
		})
		if index < 0 {
			state.Projects = append(state.Projects, project{Repository: item.repository, Path: component.Path, FirstSeen: now})
			index = len(state.Projects) - 1
		}
		p := &state.Projects[index]
		if !p.ResolvedAt.IsZero() { // it came back
			p.FirstSeen, p.ResolvedAt, p.PullRequest = now, time.Time{}, ""
		}
		p.Component, p.Fixed = component.String(), item.finding.FixedVersion
		if url := pullRequests[item.repository+"\x00"+component.Ecosystem+"\x00"+component.Name]; url != "" {
			p.PullRequest = url
		}
	}
	for _, id := range slices.Sorted(maps.Keys(records)) {
		if !slices.Contains(order, id) {
			order = append(order, id)
		}
	}
	return order
}

func nameOf(component string) string {
	if i := strings.LastIndex(component, "@"); i > 0 {
		return component[:i]
	}
	return component
}

func issueTitle(state record) string {
	name := ""
	if len(state.Projects) > 0 {
		name = " in " + nameOf(state.Projects[0].Component)
	}
	return fmt.Sprintf("%s%s (%s)", state.ID, name, state.Severity)
}

func render(state record) (string, error) {
	var out strings.Builder
	fmt.Fprintf(&out, "%s\n\n", report.Escape(state.Summary))
	fmt.Fprintf(&out, "Severity: %s. Details: %s.\n", state.Severity, report.Link(state.ID, state.URL))
	if state.Briefing != "" {
		fmt.Fprintf(&out, "\n**Urgent:** %s covers this threat.\n", report.Link("Zero Wire", state.Briefing))
	}
	out.WriteString("\n| Project | Component | Where | Fixed in | Status |\n| --- | --- | --- | --- | --- |\n")
	for _, p := range state.Projects {
		status := "open since " + p.FirstSeen.Format(time.DateOnly)
		switch {
		case !p.ResolvedAt.IsZero():
			status = "resolved on " + p.ResolvedAt.Format(time.DateOnly)
		case p.PullRequest != "":
			status = report.Link("review the pull request", p.PullRequest)
		case p.Fixed == "":
			status = "waiting for a fix"
		}
		fixed := "none yet"
		if p.Fixed != "" {
			fixed = report.Code(p.Fixed)
		}
		fmt.Fprintf(&out, "| %s | %s | %s | %s | %s |\n", report.Escape(p.Repository), report.Code(p.Component), report.Escape(p.Path), fixed, status)
	}
	out.WriteString("\nMendwire updates this issue and closes it when no project is affected.\n")
	return marker.Append(out.String(), state)
}
