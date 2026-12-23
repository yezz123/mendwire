// Package tracker keeps one issue for each vulnerability that needs attention,
// listing every project it affects, and summarises progress each week.
package tracker

import (
	"cmp"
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
	"github.com/yezz123/mendwire/internal/triage"
)

const (
	issueLabel  = "mendwire"
	digestLabel = "mendwire-digest"
	// TriageLabel asks the agent to look at an issue.
	TriageLabel = "triage"
	labelColor  = "0e6b5c"
)

// Tracker reads and writes issues in one repository.
type Tracker struct {
	GitHub *github.Client
	Config config.Config
	Log    *slog.Logger
	Now    func() time.Time
}

// record is the state of one vulnerability, kept in its issue. Its JSON names
// must not change, because Mendwire still has to read the issues that exist.
type record struct {
	ID        string         `json:"id"`
	Severity  model.Severity `json:"severity"`
	Summary   string         `json:"summary"`
	URL       string         `json:"url,omitempty"`
	Briefing  string         `json:"briefing,omitempty"`
	Exploited string         `json:"exploited,omitempty"` // the day CISA listed it
	Published time.Time      `json:"published,omitzero"`
	Places    []place        `json:"projects"`
	Answers   []answer       `json:"answers,omitempty"`
}

// place is one component in one file of a repository.
type place struct {
	Repository  string    `json:"repository"`
	Component   string    `json:"component"`
	Path        string    `json:"path"`
	Fixed       string    `json:"fixed,omitempty"`
	FirstSeen   time.Time `json:"first_seen"`
	ResolvedAt  time.Time `json:"resolved_at,omitzero"`
	PullRequest string    `json:"pull_request,omitempty"`
	// ChecksFail says that the project's own CI fails on the pull request.
	ChecksFail bool `json:"checks_fail,omitempty"`
	// Due is the last day to resolve it, and Days is how long that priority
	// allows.
	Due  time.Time `json:"due,omitzero"`
	Days int       `json:"days,omitempty"`
	// Accepted is why the configuration ignores the vulnerability here.
	Accepted string `json:"accepted,omitempty"`

	Priority model.Severity `json:"priority,omitempty"`
	Why      string         `json:"why,omitempty"`
	// Workaround links to the pull request with a temporary change, and Change
	// is its text when there is no pull request.
	Workaround string `json:"workaround,omitempty"`
	Change     string `json:"change,omitempty"`
	// OnlyInTools marks a component that only development tools use.
	OnlyInTools bool `json:"only_in_tools,omitempty"`
}

// answer is what the agent found out about one repository.
type answer struct {
	Repository string `json:"repository"`
	// Commit is the version of the code that the agent read.
	Commit string `json:"commit"`
	triage.Answer
}

func (p place) open() bool { return p.ResolvedAt.IsZero() }

// schedule sets the deadline. When something becomes more urgent, its new time
// starts now. When it becomes less urgent, its time counts from the first day.
func (p *place) schedule(days int, now time.Time) {
	today := now.Truncate(24 * time.Hour)
	switch {
	case days == 0:
		p.Due = time.Time{}
	case days == p.Days:
	case p.Due.IsZero():
		p.Due = today.AddDate(0, 0, days)
	case days < p.Days:
		if due := today.AddDate(0, 0, days); due.Before(p.Due) {
			p.Due = due
		}
	default:
		if due := p.FirstSeen.Truncate(24*time.Hour).AddDate(0, 0, days); due.After(p.Due) {
			p.Due = due
		}
	}
	p.Days = days
}

// late returns how many days ago the deadline was, or 0.
func (p place) late(now time.Time) int {
	if !p.open() || p.Due.IsZero() {
		return 0
	}
	return max(0, int(now.Truncate(24*time.Hour).Sub(p.Due).Hours()/24))
}

func (r record) open() bool { return slices.ContainsFunc(r.Places, place.open) }

// urgent returns the place with the highest priority. Resolved ones only count
// when nothing is open.
func (r record) urgent() place {
	var most place
	for i, p := range r.Places {
		if i == 0 || p.open() && !most.open() || p.open() == most.open() && p.Priority > most.Priority {
			most = p
		}
	}
	return most
}

// onlyInTools reports whether no open place runs the component.
func (r record) onlyInTools() bool {
	return !slices.ContainsFunc(r.Places, func(p place) bool { return p.open() && !p.OnlyInTools })
}

// Summary counts what Sync did.
type Summary struct {
	Created, Updated, Closed int
	// Waiting counts vulnerabilities without an issue because of the limit.
	Waiting int
	// OnlyInTools counts vulnerabilities without an issue because only
	// development tools have them. They still get updates.
	OnlyInTools int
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
	if err := t.GitHub.EnsureLabel(ctx, name, TriageLabel, labelColor, "Asks Mendwire's agent to read this issue and look at the code"); err != nil {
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

	now := t.Now().UTC().Truncate(time.Second)
	order := t.merge(records, results, published, now)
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
		case !exists && state.onlyInTools():
			summary.OnlyInTools++
			continue
		case !exists && summary.Created >= t.Config.Tracker.NewIssues:
			summary.Waiting++
			continue
		case !exists:
			issue, err = t.GitHub.CreateIssue(ctx, name, change.Title, change.Body, []string{issueLabel})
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
			continue
		}
		t.assign(ctx, issue.Number, t.newOwners(*state, exists, now))
	}
	if err := t.syncWeaknesses(ctx, results, now, &summary); err != nil {
		problems = append(problems, err)
	}
	return summary, errors.Join(problems...)
}

// newOwners returns who has to know about an issue: everyone for a new issue,
// and later only the owners of projects that joined in this run.
func (t *Tracker) newOwners(state record, exists bool, now time.Time) []string {
	var owners []string
	for _, p := range state.Places {
		if owner := t.Config.Owner(p.Repository); p.open() && owner != "" && (!exists || p.FirstSeen.Equal(now)) && !slices.Contains(owners, owner) {
			owners = append(owners, owner)
		}
	}
	return owners
}

// assign never stops a run: an issue without an owner is better than none.
func (t *Tracker) assign(ctx context.Context, number int, owners []string) {
	if len(owners) == 0 {
		return
	}
	assigned, err := t.GitHub.Assign(ctx, t.Config.Tracker.Repository, number, owners)
	for _, owner := range owners {
		if !slices.ContainsFunc(assigned, func(name string) bool { return strings.EqualFold(name, owner) }) {
			t.Log.Warn("could not assign an issue; the owner needs access to tracker.repository", "issue", number, "owner", owner, "error", err)
		}
	}
}

// reappeared reports whether a project became affected after the issue was
// closed. An issue that a person closed earlier stays closed.
func (t *Tracker) reappeared(state record, issue github.Issue) bool {
	return issue.ClosedAt == nil || slices.ContainsFunc(state.Places, func(p place) bool {
		return p.ResolvedAt.IsZero() && p.FirstSeen.After(*issue.ClosedAt)
	})
}

// merge updates the records with new results and returns the IDs in the order
// to handle them. Projects that could not be checked keep their state.
func (t *Tracker) merge(records map[string]*record, results bundle.Bundle, published []publish.Result, now time.Time) []string {
	var order []string
	pullRequests := map[string]publish.Result{}
	workarounds := map[string]publish.Result{}
	for _, result := range published {
		key := result.Repository + "\x00" + result.Ecosystem + "\x00" + result.Package
		switch {
		case result.Workaround != "":
			workarounds[key+"\x00"+result.Workaround] = result
		case result.URL != "":
			pullRequests[key] = result
		}
	}

	type entry struct {
		finding    model.Finding
		repository *bundle.Repository
		answer     *answer
		decision   triage.Decision
	}
	var current []entry
	for i := range results.Repositories {
		repository := &results.Repositories[i]
		if repository.Error != "" || !repository.Scan.Complete() {
			continue
		}
		t.resolve(records, repository, now)
		var answers []triage.Answer
		if t.Config.Triage.Mode.Shows() {
			answers = repository.Triage.Answers
		}
		for _, finding := range triage.Urgent(repository.Scan, answers, t.Config.Threshold(), t.Config.IgnoreUnfixed) {
			item := entry{finding: finding, repository: repository}
			if t.Config.Triage.Mode.Shows() {
				item.answer = latest(records[finding.Advisory.ID], repository, finding)
			}
			if item.answer == nil {
				item.decision = triage.Decide(finding, nil)
			} else {
				item.decision = triage.Decide(finding, &item.answer.Answer)
			}
			current = append(current, item)
		}
	}
	slices.SortStableFunc(current, func(a, b entry) int {
		return triage.Compare(a.finding, b.finding, a.decision.Priority, b.decision.Priority)
	})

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
		state.Exploited = ""
		if advisory.Exploited != nil {
			state.Exploited = cmp.Or(advisory.Exploited.Added, "an unknown day")
		}
		index := slices.IndexFunc(state.Places, func(p place) bool {
			return p.Repository == item.repository.Name && p.Path == component.Path && nameOf(p.Component) == component.Name
		})
		if index < 0 {
			state.Places = append(state.Places, place{Repository: item.repository.Name, Path: component.Path, FirstSeen: now})
			index = len(state.Places) - 1
		}
		p := &state.Places[index]
		if !p.open() { // it came back
			*p = place{Repository: p.Repository, Path: p.Path, FirstSeen: now}
		}
		p.Component, p.Fixed = component.String(), item.finding.FixedVersion
		p.Priority, p.Why, p.OnlyInTools = item.decision.Priority, item.decision.Why, triage.OnlyInTools(item.finding)
		key := item.repository.Name + "\x00" + component.Ecosystem + "\x00" + component.Name
		if made := pullRequests[key]; made.URL != "" {
			p.PullRequest, p.ChecksFail = made.URL, made.ChecksFail
		}
		p.schedule(t.Config.Tracker.Deadlines.Days(p.Priority, triage.Attacked(item.finding)), now)
		if made := workarounds[key+"\x00"+advisory.ID]; made.URL != "" {
			p.Workaround, p.Change = made.URL, ""
		} else if made.Change != "" {
			p.Workaround, p.Change = "", made.Change
		}
		state.keep(item.repository.Name, component, item.answer)
	}
	for _, id := range slices.Sorted(maps.Keys(records)) {
		if !slices.Contains(order, id) {
			order = append(order, id)
		}
	}
	return order
}

// resolve closes what a repository no longer has, or what a person accepted.
func (t *Tracker) resolve(records map[string]*record, repository *bundle.Repository, now time.Time) {
	present, accepted := map[string]bool{}, map[string]string{}
	for _, finding := range repository.Scan.Findings {
		present[finding.Advisory.ID] = true
	}
	for _, ignored := range repository.Scan.Ignored {
		accepted[ignored.Advisory.ID] = ignored.Reason
	}
	for _, state := range records {
		if present[state.ID] {
			continue
		}
		for i := range state.Places {
			if p := &state.Places[i]; p.Repository == repository.Name && p.open() {
				p.ResolvedAt, p.Accepted = now, accepted[state.ID]
			}
		}
	}
}

// latest returns the newest answer about a finding: from this run, or else the
// one in the issue, as long as it is about the same version.
func latest(state *record, repository *bundle.Repository, finding model.Finding) *answer {
	if found := triage.Find(repository.Triage.Answers, finding); found != nil {
		kept := *found
		kept.Basis, kept.Proof = "", slices.Clone(found.Proof)
		for i := range kept.Proof {
			kept.Proof[i].Text = "" // the link shows it to those who may see the code
		}
		return &answer{repository.Name, repository.Commit, kept}
	}
	if state == nil {
		return nil
	}
	for _, earlier := range state.Answers {
		if earlier.Repository == repository.Name && earlier.Matches(finding) && slices.Contains(earlier.Versions, finding.Component.Version) {
			return &earlier
		}
	}
	return nil
}

// keep stores the answer about a component, or removes an outdated one.
func (r *record) keep(repository string, component model.Component, found *answer) {
	about := func(a answer) bool {
		return a.Repository == repository && a.Package == component.Name && a.Ecosystem == component.Ecosystem
	}
	index := slices.IndexFunc(r.Answers, about)
	switch {
	case found == nil:
		r.Answers = slices.DeleteFunc(r.Answers, about)
	case index < 0:
		r.Answers = append(r.Answers, *found)
	default:
		r.Answers[index] = *found
	}
}

func nameOf(component string) string {
	if i := strings.LastIndex(component, "@"); i > 0 {
		return component[:i]
	}
	return component
}

func issueTitle(state record) string {
	name := ""
	if len(state.Places) > 0 {
		name = " in " + nameOf(state.Places[0].Component)
	}
	return fmt.Sprintf("%s%s (%s)", state.ID, name, state.urgent().Priority)
}

// maxIssue is a little below the longest text that GitHub accepts.
const maxIssue = 65_000

// render writes the text of an issue. When it gets too long, it leaves out the
// text of the workarounds, which are also in the run's artifact.
func render(state record) (string, error) {
	text, err := write(state)
	if err != nil || len(text) <= maxIssue {
		return text, err
	}
	state.Places = slices.Clone(state.Places)
	for i := range state.Places {
		state.Places[i].Change = ""
	}
	return write(state)
}

func write(state record) (string, error) {
	var out strings.Builder
	fmt.Fprintf(&out, "%s\n\n", report.Escape(state.Summary))
	most := state.urgent()
	fmt.Fprintf(&out, "**Priority: %s**, because %s.", most.Priority, report.Escape(most.Why))
	if most.Priority != state.Severity {
		fmt.Fprintf(&out, " Official rating: %s.", state.Severity)
	}
	fmt.Fprintf(&out, " Details: %s.\n", report.Link(state.ID, state.URL))
	if state.Exploited != "" {
		fmt.Fprintf(&out, "\n**Urgent:** attackers use it. CISA listed it on %s.\n", report.Escape(state.Exploited))
	}
	if state.Briefing != "" {
		fmt.Fprintf(&out, "\n**Urgent:** %s covers this threat.\n", report.Link("Zero Wire", state.Briefing))
	}
	out.WriteString("\n| Project | Component | Where | Fixed in | Due | Status |\n| --- | --- | --- | --- | --- | --- |\n")
	for _, p := range state.Places {
		status := "open since " + p.FirstSeen.Format(time.DateOnly)
		switch {
		case p.Accepted != "":
			status = "accepted on " + p.ResolvedAt.Format(time.DateOnly) + ": " + report.Escape(p.Accepted)
		case !p.open():
			status = "resolved on " + p.ResolvedAt.Format(time.DateOnly)
		case p.PullRequest != "":
			status = report.Link("review the pull request", p.PullRequest)
			if p.ChecksFail {
				status += ", which fails the project's own checks"
			}
		case p.Fixed == "":
			status = "waiting for a fix"
		}
		if p.open() && p.Workaround != "" {
			status += ", " + report.Link("temporary workaround", p.Workaround)
		} else if p.open() && p.Change != "" {
			status += ", temporary workaround below"
		}
		fixed := "none yet"
		if p.Fixed != "" {
			fixed = report.Code(p.Fixed)
		}
		due := ""
		if p.open() && !p.Due.IsZero() {
			due = p.Due.Format(time.DateOnly)
		}
		fmt.Fprintf(&out, "| %s | %s | %s | %s | %s | %s |\n", report.Escape(p.Repository), report.Code(p.Component), report.Escape(p.Path), fixed, due, status)
	}
	for _, found := range state.Answers {
		if slices.ContainsFunc(state.Places, func(p place) bool { return p.open() && p.Repository == found.Repository }) {
			out.WriteString("\n" + describe(found))
		}
	}
	shown := map[string]bool{}
	for _, p := range state.Places {
		if p.open() && p.Change != "" && !shown[p.Repository] {
			shown[p.Repository] = true
			fmt.Fprintf(&out, "\n<details><summary>Temporary workaround for %s</summary>\n\n%s is public, so this has no pull request, which would show the weak spot. "+
				"The tests pass with this change. Save it as a file and use <code>git apply</code>.\n\n%s\n\n</details>\n",
				report.Escape(p.Repository), report.Escape(p.Repository), report.Block("diff", p.Change))
		}
	}
	out.WriteString("\nMendwire updates this issue and closes it when no project is affected.")
	if len(state.Answers) > 0 {
		fmt.Fprintf(&out, " If you know more, write a comment, for example with logs, and add the label `%s`. The agent then looks again.", TriageLabel)
	}
	out.WriteString("\n")
	return marker.Append(out.String(), state)
}
