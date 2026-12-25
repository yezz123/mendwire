// Package tracker keeps one issue for each vulnerability that needs attention,
// listing every project it affects, and summarises progress each week.
package tracker

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/marker"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/publish"
)

const (
	// IssueLabel is on every issue about a vulnerability.
	IssueLabel  = "mendwire"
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
	// Patience is how long a change of the costs waits before it looks whether
	// another job has overwritten it.
	Patience time.Duration
}

// Summary counts what Sync did.
type Summary struct {
	Created, Updated, Closed int
	// Waiting counts the new issues that the limit leaves for a later run.
	Waiting int
	// OnlyInTools counts vulnerabilities without an issue because only
	// development tools have them. They still get updates.
	OnlyInTools int
}

// progress is what Sync has done so far.
type progress struct {
	Summary
	now time.Time
	// started is when the run began, and checked has the projects that it could
	// check. The request of a person has none of them.
	started time.Time
	checked map[string]bool
	// tried counts new issues, also those that GitHub refused. Else a run would
	// ask for every one of them when GitHub accepts none.
	tried int
	// access holds which owners can be assigned.
	access map[string]bool
}

// begin starts what a run or a request does.
func (t *Tracker) begin() *progress {
	return &progress{now: t.Now().UTC().Truncate(time.Second), checked: map[string]bool{}, access: map[string]bool{}}
}

// beginRun starts what a run does.
func (t *Tracker) beginRun(results bundle.Bundle) *progress {
	done := t.begin()
	done.started = results.StartedAt.UTC().Truncate(time.Second)
	for _, repository := range results.Repositories {
		done.checked[repository.Name] = repository.Complete()
	}
	return done
}

// task brings one issue in line with a run.
type task struct {
	name     string
	priority model.Severity
	sync     func() error
}

// syncAll begins with what is most urgent, because a run opens only so many new
// issues. One that fails does not stop the others.
func syncAll(tasks []task) error {
	slices.SortStableFunc(tasks, func(a, b task) int { return cmp.Compare(b.priority, a.priority) })
	var problems []error
	for _, task := range tasks {
		if err := task.sync(); err != nil {
			problems = append(problems, fmt.Errorf("%s: %w", task.name, err))
		}
	}
	return errors.Join(problems...)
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

// tracked is the issue of one vulnerability, with the record in it.
type tracked struct {
	issue github.Issue
	state record
}

// issues reads what the tracker holds, the newest issue first.
func (t *Tracker) issues(ctx context.Context) ([]tracked, error) {
	issues, err := t.GitHub.Issues(ctx, t.Config.Tracker.Repository, IssueLabel)
	var known []tracked
	for _, issue := range issues {
		var state record
		if marker.Read(issue.Body, &state) && state.ID != "" {
			t.spell(&state)
			known = append(known, tracked{issue, state})
		}
	}
	return known, err
}

// spell writes the names of the projects in a record as the configuration does
// now. GitHub does not care about upper and lower case, so it is no new project.
func (t *Tracker) spell(state *record) {
	for i := range state.Places {
		state.Places[i].Repository = t.spelled(state.Places[i].Repository)
	}
	for i := range state.Answers {
		state.Answers[i].Repository = t.spelled(state.Answers[i].Repository)
	}
}

func (t *Tracker) spelled(repository string) string {
	if known, found := t.Config.Repository(repository); found {
		return known.Name
	}
	return repository
}

// Sync brings the issues in line with the results of a run.
func (t *Tracker) Sync(ctx context.Context, results bundle.Bundle, published []publish.Result) (Summary, error) {
	if err := t.Check(ctx); err != nil {
		return Summary{}, err
	}
	name := t.Config.Tracker.Repository
	if err := t.GitHub.EnsureLabel(ctx, name, IssueLabel, labelColor, "A vulnerability tracked by Mendwire"); err != nil {
		return Summary{}, err
	}
	if err := t.GitHub.EnsureLabel(ctx, name, TriageLabel, labelColor, "Asks Mendwire's agent to read this issue and look at the code"); err != nil {
		return Summary{}, err
	}
	issues, err := t.issues(ctx)
	if err != nil {
		return Summary{}, err
	}
	var unread error
	if t.Config.Triage.Mode.Shows() { // or no issue has an answer
		var comments []Correction
		comments, unread = t.corrections(ctx)
		for i := range issues {
			issues[i].state.attach(under(comments, issues[i].issue.Number), unread)
		}
	}
	aboutFiles, err := t.weaknessIssues(ctx) // the others go on without them, but may not notice late results
	var places []place
	for _, item := range aboutFiles {
		places = append(places, item.state.Project)
	}
	known := map[string]*github.Issue{}
	records := map[string]*record{}
	for _, item := range issues { // of two about the same vulnerability, an open one counts
		if id := item.state.ID; records[id] == nil || known[id].State != "open" && item.issue.State == "open" {
			known[id], records[id] = &item.issue, &item.state
		}
		places = append(places, item.state.Places...)
	}
	results, late := t.withoutLate(results, places)
	done := t.beginRun(results)
	followIDs(known, records, results)
	forget(records, results, done.now)

	order := t.merge(records, results, published, done.now)
	t.checkExposures(records, late)

	var tasks []task
	for _, id := range order {
		tasks = append(tasks, task{id, records[id].urgent().Priority, func() error {
			return t.syncVulnerability(ctx, known[id], *records[id], done)
		}})
	}
	if err == nil {
		var more []task
		more, err = t.weaknessTasks(ctx, aboutFiles, results, published, done)
		tasks = append(tasks, more...)
	}
	err = errors.Join(err, unread, syncAll(tasks))
	return done.Summary, err
}

// syncVulnerability brings one issue in line with its record. The issue is nil
// for something new.
func (t *Tracker) syncVulnerability(ctx context.Context, issue *github.Issue, state record, done *progress) error {
	if issue == nil && !state.open() || state.waits {
		return nil
	}
	if issue == nil && state.onlyInTools() {
		done.OnlyInTools++
		return nil
	}
	change := github.IssueChange{Title: issueTitle(state)}
	switch {
	case issue == nil: // a new one
	case issue.State == "open" && !state.open():
		change.State, change.StateReason = "closed", "completed"
	case issue.State != "open" && state.open() && (t.reappeared(state, *issue) || newlyAttacked(state, *issue)):
		change.State = "open"
	}
	var owners []string
	if issue == nil || issue.State == "open" || change.State == "open" {
		owners = t.newOwners(ctx, state, done)
	}
	var err error
	if change.Body, err = textAfter(state, issue, done); err != nil {
		return err
	}
	number, err := t.save(ctx, issue, change, IssueLabel, done)
	if err != nil {
		return err
	}
	t.assign(ctx, number, owners)
	return nil
}

// save creates or changes an issue, and returns its number. It writes nothing
// when nothing has changed. The number is 0 for a new issue that has to wait,
// because this run has opened enough.
func (t *Tracker) save(ctx context.Context, issue *github.Issue, change github.IssueChange, label string, done *progress) (int, error) {
	name := t.Config.Tracker.Repository
	if issue == nil {
		if done.tried >= t.Config.Tracker.NewIssues {
			done.Waiting++
			return 0, nil
		}
		done.tried++
		created, err := t.GitHub.CreateIssue(ctx, name, change.Title, change.Body, []string{label})
		if err != nil {
			return 0, err
		}
		done.Created++
		return created.Number, nil
	}
	if change.State == "" && unchanged(*issue, change.Body) {
		return issue.Number, nil
	}
	if err := t.GitHub.UpdateIssue(ctx, name, issue.Number, change); err != nil {
		return 0, err
	}
	if change.State == "closed" {
		done.Closed++
	} else {
		done.Updated++
	}
	return issue.Number, nil
}

// unchanged reports whether an issue needs no new text. A closed one only does
// when its record changes, because nobody reads new wording there.
func unchanged(issue github.Issue, text string) bool {
	return sameText(issue.Body, text) || issue.State == "closed" && marker.Same(issue.Body, text)
}

// sameText compares without what GitHub changes: the line ends, and the spaces
// around the text.
func sameText(onGitHub, text string) bool {
	plain := func(s string) string { return strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n")) }
	return plain(onGitHub) == plain(text)
}

// newOwners returns the owners of the projects that joined an issue in this run,
// and those who had no access before. For the others, a person may have changed
// who it is assigned to.
func (t *Tracker) newOwners(ctx context.Context, state record, done *progress) []string {
	before := map[string]bool{}
	for _, p := range state.Places {
		before[p.Repository] = before[p.Repository] || p.FirstSeen.Before(done.now)
	}
	var owners []string
	for i := range state.Places {
		if p := &state.Places[i]; p.open() && (!before[p.Repository] || p.Unassigned) {
			owners = append(owners, t.ownersOf(ctx, p, done)...)
		}
	}
	slices.Sort(owners)
	return slices.Compact(owners)
}

// ownersOf returns the owner of a project, if there is one with access to the
// tracker. The place notes when the access is missing.
func (t *Tracker) ownersOf(ctx context.Context, p *place, done *progress) []string {
	owner := t.Config.Owner(p.Repository)
	if owner == "" {
		return nil
	}
	can, asked := done.access[owner]
	if !asked {
		var err error
		if can, err = t.GitHub.CanAssign(ctx, t.Config.Tracker.Repository, owner); !can {
			t.Log.Warn("could not assign issues; the owner needs access to tracker.repository", "owner", owner, "error", err)
		}
		done.access[owner] = can
	}
	if p.Unassigned = !can; !can {
		return nil
	}
	return []string{owner}
}

// assign never stops a run: an issue without an owner is better than none.
func (t *Tracker) assign(ctx context.Context, number int, owners []string) {
	if number == 0 || len(owners) == 0 {
		return
	}
	if err := t.GitHub.Assign(ctx, t.Config.Tracker.Repository, number, owners); err != nil {
		t.Log.Warn("could not assign an issue", "issue", number, "owners", owners, "error", err)
	}
}

// newlyAttacked reports whether attackers use the vulnerability now, but did not
// when the issue got its text. Closing it was no decision about that.
func newlyAttacked(state record, issue github.Issue) bool {
	var before record
	return state.attacked() && marker.Read(issue.Body, &before) && !before.attacked()
}

// reappeared reports whether a project became affected after the issue was
// closed. An issue that a person closed earlier stays closed.
func (t *Tracker) reappeared(state record, issue github.Issue) bool {
	return issue.ClosedAt == nil || slices.ContainsFunc(state.Places, func(p place) bool {
		return p.ResolvedAt.IsZero() && p.FirstSeen.After(*issue.ClosedAt)
	})
}
