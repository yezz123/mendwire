package tracker

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/marker"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/report"
	"github.com/yezz123/mendwire/internal/scanner"
)

// weaknessLabel is for issues about a project's own files. There is one for each
// project and tool, because one change often solves many of these problems.
const weaknessLabel = "mendwire-files"

// weaknessRecord is the state of such an issue.
type weaknessRecord struct {
	Tool    string           `json:"tool"`
	Commit  string           `json:"commit"`
	Found   []model.Weakness `json:"found,omitempty"`
	Project project          `json:"project"`
}

func (r weaknessRecord) key() string { return r.Project.Repository + "\x00" + r.Tool }

func (r weaknessRecord) title() string {
	what := "Leaked secrets"
	if r.Tool == scanner.Zizmor {
		what = "Unsafe workflows"
	}
	return fmt.Sprintf("%s in %s (%s)", what, r.Project.Repository, r.Project.Priority)
}

type weaknessIssue struct {
	issue github.Issue
	state weaknessRecord
}

func (t *Tracker) weaknessIssues(ctx context.Context) ([]weaknessIssue, error) {
	issues, err := t.GitHub.Issues(ctx, t.Config.Tracker.Repository, weaknessLabel)
	var known []weaknessIssue
	for _, issue := range issues {
		var state weaknessRecord
		if marker.Read(issue.Body, &state) && state.Tool != "" {
			known = append(known, weaknessIssue{issue, state})
		}
	}
	return known, err
}

// syncWeaknesses brings these issues in line with a run. A tool that could not
// finish changes nothing.
func (t *Tracker) syncWeaknesses(ctx context.Context, results bundle.Bundle, now time.Time, summary *Summary) error {
	if !slices.ContainsFunc(results.Repositories, func(r bundle.Repository) bool { return len(r.Weaknesses.Checked) > 0 }) {
		return nil
	}
	known, err := t.weaknessIssues(ctx)
	if err != nil {
		return err
	}
	var problems []error
	for _, repository := range results.Repositories {
		for _, tool := range repository.Weaknesses.Checked {
			next := weaknessRecord{Tool: tool, Commit: repository.Commit, Project: project{Repository: repository.Name, FirstSeen: now}}
			for _, found := range repository.Weaknesses.Found {
				if found.Tool == tool {
					next.Found = append(next.Found, found)
					next.Project.Priority = max(next.Project.Priority, found.Severity)
				}
			}
			var earlier *weaknessIssue
			if index := slices.IndexFunc(known, func(k weaknessIssue) bool { return k.state.key() == next.key() }); index >= 0 {
				earlier = &known[index]
			}
			if err := t.syncWeakness(ctx, earlier, next, now, summary); err != nil {
				problems = append(problems, fmt.Errorf("%s in %s: %w", tool, repository.Name, err))
			}
		}
	}
	return errors.Join(problems...)
}

func (t *Tracker) syncWeakness(ctx context.Context, earlier *weaknessIssue, next weaknessRecord, now time.Time, summary *Summary) error {
	name := t.Config.Tracker.Repository
	needed := next.Project.Priority >= t.Config.Threshold()
	change := github.IssueChange{}
	switch {
	case earlier == nil && !needed:
		return nil
	case earlier == nil:
	case !needed && earlier.issue.State != "open":
		return nil
	case !needed:
		next.Project = earlier.state.Project
		next.Project.ResolvedAt = now
		change.State, change.StateReason = "closed", "completed"
	case earlier.state.Project.open():
		if earlier.issue.State != "open" { // a person closed it
			if !slices.ContainsFunc(next.Found, func(w model.Weakness) bool { return !has(earlier.state.Found, w) }) {
				return nil
			}
			change.State = "open"
			break // something new is a new decision
		}
		priority := next.Project.Priority
		next.Project = earlier.state.Project
		next.Project.Priority = priority
		if slices.Equal(next.Found, earlier.state.Found) {
			next.Commit = earlier.state.Commit // the links still work
		}
	default: // it came back
		change.State = "open"
	}
	if needed {
		next.Project.schedule(t.Config.Tracker.Deadlines.Days(next.Project.Priority, false), now)
	}
	text, err := next.write()
	if err != nil {
		return err
	}
	change.Title, change.Body = next.title(), text
	switch {
	case earlier == nil:
		if err := t.GitHub.EnsureLabel(ctx, name, weaknessLabel, labelColor, "A problem in a project's own files, found by Mendwire"); err != nil {
			return err
		}
		created, err := t.GitHub.CreateIssue(ctx, name, change.Title, change.Body, []string{weaknessLabel})
		if err != nil {
			return err
		}
		summary.Created++
		if owner := t.Config.Owner(next.Project.Repository); owner != "" {
			t.assign(ctx, created.Number, []string{owner})
		}
		return nil
	case change.State == "closed":
		summary.Closed++
	case change.State == "" && strings.TrimSpace(strings.ReplaceAll(earlier.issue.Body, "\r\n", "\n")) == strings.TrimSpace(text):
		return nil
	default:
		summary.Updated++
	}
	return t.GitHub.UpdateIssue(ctx, name, earlier.issue.Number, change)
}

// has compares without the line, which changes with every edit above it.
func has(found []model.Weakness, wanted model.Weakness) bool {
	return slices.ContainsFunc(found, func(w model.Weakness) bool { return w.ID() == wanted.ID() && w.File == wanted.File })
}

const (
	secretAdvice = "This issue does not show them. For each real one:\n\n" +
		"1. Revoke it where it was made, and create a new one. Deleting the line is not enough, because Git keeps the old version.\n" +
		"2. Keep the new one out of the code, for example in a secret of the repository.\n"
	workflowAdvice = "Attackers use such settings to steal tokens or to change what a project publishes. Each name links to an explanation, and to how to fix it.\n"
)

func (r weaknessRecord) write() (string, error) {
	var out strings.Builder
	repository := report.Escape(r.Project.Repository)
	tool := "Gitleaks"
	if r.Tool == scanner.Zizmor {
		tool = "zizmor"
	}
	fmt.Fprintf(&out, "**Priority: %s.**", r.Project.Priority)
	if !r.Project.Due.IsZero() {
		fmt.Fprintf(&out, " Due on %s.", r.Project.Due.Format(time.DateOnly))
	}
	switch {
	case !r.Project.open():
		fmt.Fprintf(&out, " Resolved on %s.\n", r.Project.ResolvedAt.Format(time.DateOnly))
	case r.Tool == scanner.Zizmor:
		fmt.Fprintf(&out, "\n\nThe GitHub Actions workflows of %s have %s. %s", repository, count(len(r.Found), "unsafe setting"), workflowAdvice)
	default:
		fmt.Fprintf(&out, "\n\n%s in the files of %s look like passwords, keys or tokens. %s", count(len(r.Found), "text"), repository, secretAdvice)
	}
	if len(r.Found) > 0 {
		out.WriteString("\n" + report.Weaknesses(r.Project.Repository, r.Commit, r.Found))
	}
	if r.Project.open() {
		first := r.Found[0]
		fmt.Fprintf(&out, "\nIf one of them is fine, add this to `mendwire.yml` in a pull request:\n\n```yaml\nignore:\n  - id: %s\n    path: %s\n    repository: %s\n    reason: \"\"\n```\n",
			quote(first.ID()), quote(first.File), quote(r.Project.Repository))
	}
	fmt.Fprintf(&out, "\nFound by %s. Mendwire updates this issue and closes it when nothing urgent is left.\n", tool)
	return marker.Append(out.String(), r)
}

func count(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}

// weaknessDigest lists the open issues about the projects' own files.
func weaknessDigest(known []weaknessIssue, now time.Time) string {
	open := slices.DeleteFunc(slices.Clone(known), func(k weaknessIssue) bool { return k.issue.State != "open" })
	if len(open) == 0 {
		return ""
	}
	slices.SortStableFunc(open, func(a, b weaknessIssue) int {
		return cmp.Or(cmp.Compare(b.state.Project.late(now), a.state.Project.late(now)), cmp.Compare(b.state.Project.Priority, a.state.Project.Priority))
	})
	var out strings.Builder
	out.WriteString("\n### In the projects' own files\n\n| Problem | Places | Due |\n| --- | ---: | --- |\n")
	for _, item := range open {
		due := ""
		if late := item.state.Project.late(now); late > 0 {
			due = "**" + days(time.Duration(late)*24*time.Hour) + " late**"
		} else if !item.state.Project.Due.IsZero() {
			due = item.state.Project.Due.Format(time.DateOnly)
		}
		fmt.Fprintf(&out, "| %s | %d | %s |\n", report.Link(item.issue.Title, item.issue.URL), len(item.state.Found), due)
	}
	return out.String()
}
