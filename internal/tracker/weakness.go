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
	Tool   string `json:"tool"`
	Commit string `json:"commit"`
	// Found holds all problems of a run. In an issue, it only holds the kinds of
	// them that fit. More counts the other kinds, and Count all problems.
	Found []model.Weakness `json:"found,omitempty"`
	More  int              `json:"more,omitempty"`
	Count int              `json:"count,omitempty"`
	// Project names no component and no path, because the issue is about all of
	// the project's own files.
	Project place `json:"project"`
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
			next := foundBy(tool, repository, now)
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

// foundBy starts a new record with what one tool found in a repository.
func foundBy(tool string, repository bundle.Repository, now time.Time) weaknessRecord {
	next := weaknessRecord{Tool: tool, Commit: repository.Commit, Project: place{Repository: repository.Name, FirstSeen: now}}
	for _, found := range repository.Weaknesses.Found {
		if found.Tool == tool {
			next.Found = append(next.Found, found)
			next.Project.Priority = max(next.Project.Priority, found.Severity)
		}
	}
	return next
}

// syncWeakness brings one issue in line with a new record. The earlier one is
// nil when there is no issue yet.
func (t *Tracker) syncWeakness(ctx context.Context, earlier *weaknessIssue, next weaknessRecord, now time.Time, summary *Summary) error {
	needed := next.Project.Priority >= t.Config.Threshold()
	isOpen := earlier != nil && earlier.issue.State == "open"
	change := github.IssueChange{}
	switch {
	case !needed && !isOpen:
		return nil
	case !needed:
		next.Project = earlier.state.Project
		next.Project.ResolvedAt = now
		change.State, change.StateReason = "closed", "completed"
	case earlier == nil: // a new issue
	case isOpen && earlier.state.Project.open():
		priority := next.Project.Priority
		next.Project = earlier.state.Project
		next.Project.Priority = priority
	case earlier.state.Project.open() && !next.hasNew(earlier.state):
		return nil // a person closed it
	default: // it came back, or something new needs a new decision
		change.State = "open"
	}
	if needed {
		next.Project.schedule(t.Config.Tracker.Deadlines.Days(next.Project.Priority, false), now)
	}
	text, err := next.textAfter(earlier)
	if err != nil {
		return err
	}
	change.Title, change.Body = next.title(), text
	if earlier != nil {
		_, err := t.save(ctx, &earlier.issue, change, weaknessLabel, summary)
		return err
	}
	if err := t.GitHub.EnsureLabel(ctx, t.Config.Tracker.Repository, weaknessLabel, labelColor, "A problem in a project's own files, found by Mendwire"); err != nil {
		return err
	}
	number, err := t.save(ctx, nil, change, weaknessLabel, summary)
	if err != nil {
		return err
	}
	summary.Created++
	if owner := t.Config.Owner(next.Project.Repository); owner != "" {
		t.assign(ctx, number, []string{owner})
	}
	return nil
}

// kinds returns the first problem of each rule and file. A later run compares
// these, without the line, which changes with every edit above it.
func kinds(found []model.Weakness) []model.Weakness {
	var all []model.Weakness
	seen := map[[2]string]bool{}
	for _, w := range found {
		if key := [2]string{w.ID(), w.File}; !seen[key] {
			seen[key] = true
			all = append(all, model.Weakness{Tool: w.Tool, Rule: w.Rule, File: w.File, Severity: w.Severity})
		}
	}
	return all
}

// hasNew reports whether there is a problem that the issue does not know. Some
// of those that it cannot name were there before.
func (r weaknessRecord) hasNew(issue weaknessRecord) bool {
	unknown := slices.DeleteFunc(kinds(r.Found), func(w model.Weakness) bool {
		return slices.ContainsFunc(issue.Found, func(known model.Weakness) bool { return known.ID() == w.ID() && known.File == w.File })
	})
	return len(unknown) > issue.More
}

const (
	secretAdvice = "This issue does not show them. For each real one:\n\n" +
		"1. Revoke it where it was made, and create a new one. Deleting the line is not enough, because Git keeps the old version.\n" +
		"2. Keep the new one out of the code, for example in a secret of the repository.\n"
	workflowAdvice = "Attackers use such settings to steal tokens or to change what a project publishes. Each name links to an explanation, and to how to fix it.\n"
)

// textAfter writes the text of an issue. A new commit alone changes nothing,
// because the links to the earlier one still work.
func (r weaknessRecord) textAfter(earlier *weaknessIssue) (string, error) {
	if earlier != nil {
		same := r
		same.Commit = earlier.state.Commit
		if text, err := same.write(); err != nil || sameText(earlier.issue.Body, text) {
			return text, err
		}
	}
	return r.write()
}

// write puts everything into one text, with as much of the record as fits.
func (r weaknessRecord) write() (string, error) {
	visible, all := r.text(), kinds(r.Found)
	r.Count = len(r.Found)
	for room := len(all); ; room /= 2 {
		r.Found, r.More = all[:room], len(all)-room
		text, err := marker.Append(visible, r)
		if err != nil || len(text) <= maxIssue {
			return text, err
		}
		if room == 0 {
			return "", errors.New("the names of the files are too long for an issue")
		}
	}
}

// maxTable leaves room in the issue for the other text and for the record.
const maxTable = 40_000

// table lists the problems, the most severe ones first, as long as they fit.
func (r weaknessRecord) table() string {
	shown := r.Found
	table := report.Weaknesses(r.Project.Repository, r.Commit, shown)
	for len(table) > maxTable {
		shown = shown[:len(shown)/2]
		table = report.Weaknesses(r.Project.Repository, r.Commit, shown)
	}
	if more := len(r.Found) - len(shown); more > 0 {
		table += fmt.Sprintf("\nand %d more.\n", more)
	}
	return table
}

func (r weaknessRecord) text() string {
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
		fmt.Fprintf(&out, "\n\nThe GitHub Actions workflows of %s have %s. %s", repository, report.Count(len(r.Found), "unsafe setting"), workflowAdvice)
	default:
		fmt.Fprintf(&out, "\n\n%s in the files of %s look like passwords, keys or tokens. %s", report.Count(len(r.Found), "text"), repository, secretAdvice)
	}
	if len(r.Found) > 0 {
		out.WriteString("\n" + r.table())
	}
	if r.Project.open() {
		first := r.Found[0]
		fmt.Fprintf(&out, "\nIf one of them is fine, add this to `mendwire.yml` in a pull request:\n\n```yaml\nignore:\n  - id: %s\n    path: %s\n    repository: %s\n    reason: \"\"\n```\n",
			quote(first.ID()), quote(first.File), quote(r.Project.Repository))
	}
	fmt.Fprintf(&out, "\nFound by %s. Mendwire updates this issue and closes it when nothing urgent is left.\n", tool)
	return out.String()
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
		project := item.state.Project
		fmt.Fprintf(&out, "| %s | %d | %s |\n", report.Link(item.issue.Title, item.issue.URL), max(item.state.Count, len(item.state.Found)), deadline(project.Due, project.late(now)))
	}
	return out.String()
}
