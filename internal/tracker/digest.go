package tracker

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/marker"
	"github.com/yezz123/mendwire/internal/report"
	"github.com/yezz123/mendwire/internal/triage"
)

const (
	week        = 7 * 24 * time.Hour
	month       = 30 * 24 * time.Hour
	digestLimit = 25
)

// Digest summarises the past week in Markdown.
func (t *Tracker) Digest(ctx context.Context) (title, text string, err error) {
	if err := t.Check(ctx); err != nil {
		return "", "", err
	}
	issues, err := t.GitHub.Issues(ctx, t.Config.Tracker.Repository, issueLabel)
	if err != nil {
		return "", "", err
	}
	costs, _, err := t.costs(ctx)
	if err != nil {
		return "", "", err
	}
	weaknesses, err := t.weaknessIssues(ctx)
	if err != nil {
		return "", "", err
	}
	now := t.Now().UTC()
	year, number := now.ISOWeek()
	return fmt.Sprintf("Mendwire week %d-W%02d", year, number), t.digest(issues, costs, now) + weaknessDigest(weaknesses, now), nil
}

// Post publishes the digest as an issue and closes the earlier ones.
func (t *Tracker) Post(ctx context.Context, title, text string) (string, error) {
	name := t.Config.Tracker.Repository
	if err := t.GitHub.EnsureLabel(ctx, name, digestLabel, labelColor, "Weekly summary by Mendwire"); err != nil {
		return "", err
	}
	earlier, err := t.GitHub.Issues(ctx, name, digestLabel)
	if err != nil {
		return "", err
	}
	for _, issue := range earlier {
		if issue.Title == title { // posted already, for example by a retried job
			return issue.URL, t.GitHub.UpdateIssue(ctx, name, issue.Number, github.IssueChange{Body: text})
		}
	}
	created, err := t.GitHub.CreateIssue(ctx, name, title, text, []string{digestLabel})
	if err != nil {
		return "", err
	}
	for _, issue := range earlier {
		if issue.State == "open" {
			if err := t.GitHub.UpdateIssue(ctx, name, issue.Number, github.IssueChange{State: "closed", StateReason: "completed"}); err != nil {
				return created.URL, err
			}
		}
	}
	return created.URL, nil
}

type openItem struct {
	issue  github.Issue
	state  record
	places []project
	late   int // days after the deadline
}

func (t *Tracker) digest(issues []github.Issue, costs costRecord, now time.Time) string {
	var open []openItem
	var found, resolved, waitingForReview, withoutFix, unconfirmed, late int
	var ages []time.Duration // from publication to resolution, over a month
	for _, issue := range issues {
		var state record
		if !marker.Read(issue.Body, &state) {
			continue
		}
		var places []project
		for _, p := range state.Projects {
			if now.Sub(p.FirstSeen) <= week {
				found++
			}
			if p.Accepted != "" {
				continue
			}
			if !p.open() {
				if now.Sub(p.ResolvedAt) <= week {
					resolved++
				}
				if now.Sub(p.ResolvedAt) <= month && !state.Published.IsZero() {
					ages = append(ages, p.ResolvedAt.Sub(state.Published))
				}
				continue
			}
			places = append(places, p)
			switch {
			case p.Fixed == "":
				withoutFix++
			case p.PullRequest != "":
				waitingForReview++
			}
		}
		if len(places) > 0 && issue.State == "open" {
			if slices.ContainsFunc(state.Answers, func(a answer) bool {
				return a.Verdict == triage.NotAffected && slices.ContainsFunc(places, func(p project) bool { return p.Repository == a.Repository })
			}) {
				unconfirmed++
			}
			item := openItem{issue: issue, state: state, places: places}
			for _, p := range places {
				item.late = max(item.late, p.late(now))
			}
			if item.late > 0 {
				late++
			}
			open = append(open, item)
		}
	}
	slices.SortStableFunc(open, func(a, b openItem) int {
		urgent := func(item openItem) int {
			if item.state.Briefing+item.state.Exploited != "" {
				return 0
			}
			return 1
		}
		return cmp.Or(lateFirst(a, b), cmp.Compare(b.state.urgent().Priority, a.state.urgent().Priority), urgent(a)-urgent(b), a.state.Published.Compare(b.state.Published))
	})

	var out strings.Builder
	fmt.Fprintf(&out, "| | |\n| --- | ---: |\n")
	fmt.Fprintf(&out, "| Open vulnerabilities | %d |\n", len(open))
	if late > 0 {
		fmt.Fprintf(&out, "| **Late: the deadline has passed** | **%d** |\n", late)
	}
	fmt.Fprintf(&out, "| Found in a project this week | %d |\n", found)
	fmt.Fprintf(&out, "| Resolved in a project this week | %d |\n", resolved)
	fmt.Fprintf(&out, "| Waiting for a review | %d |\n", waitingForReview)
	fmt.Fprintf(&out, "| Without a published fix | %d |\n", withoutFix)
	if unconfirmed > 0 {
		fmt.Fprintf(&out, "| The agent says \"not affected\", and a person has to confirm it | %d |\n", unconfirmed)
	}
	if len(ages) > 0 {
		slices.Sort(ages)
		fmt.Fprintf(&out, "| Median time from publication to resolution, last 30 days | %s |\n", days(ages[len(ages)/2]))
	}
	if spent := costs.since(now.Add(-month)); spent > 0 {
		fmt.Fprintf(&out, "| Cost of the agent, last 30 days | $%.2f |\n", spent)
	}
	if len(open) == 0 {
		out.WriteString("\nNo vulnerability is open.\n")
		return out.String()
	}
	heading := "Open, most urgent first"
	if late > 0 {
		heading = "Open, late ones first"
	}
	fmt.Fprintf(&out, "\n### %s\n\n| Vulnerability | Priority | Due | Published | Projects |\n| --- | --- | --- | --- | --- |\n", heading)
	for i, item := range open {
		if i == digestLimit {
			fmt.Fprintf(&out, "\nand %d more in the open issues.\n", len(open)-i)
			break
		}
		var places []string
		var due time.Time
		for _, p := range item.places {
			if !p.Due.IsZero() && (due.IsZero() || p.Due.Before(due)) {
				due = p.Due
			}
			place := report.Escape(p.Repository)
			if p.PullRequest != "" {
				place = report.Link(p.Repository, p.PullRequest)
			}
			if owner := t.Config.Owner(p.Repository); owner != "" {
				place += " (" + report.Escape(owner) + ")"
			}
			if !slices.Contains(places, place) {
				places = append(places, place)
			}
		}
		published := "unknown"
		if !item.state.Published.IsZero() {
			published = days(now.Sub(item.state.Published)) + " ago"
		}
		priority := item.state.urgent().Priority.String()
		if item.state.Exploited != "" {
			priority += ", attackers use it"
		}
		if item.state.Briefing != "" {
			priority += ", " + report.Link("urgent", item.state.Briefing)
		}
		deadline := ""
		if !due.IsZero() {
			deadline = due.Format(time.DateOnly)
		}
		if item.late > 0 {
			deadline = "**" + days(time.Duration(item.late)*24*time.Hour) + " late**"
		}
		fmt.Fprintf(&out, "| %s | %s | %s | %s | %s |\n", report.Link(item.issue.Title, item.issue.URL), priority, deadline, published, strings.Join(places, ", "))
	}
	return out.String()
}

func lateFirst(a, b openItem) int {
	return cmp.Compare(min(b.late, 1), min(a.late, 1))
}

func days(duration time.Duration) string {
	switch count := int(duration.Hours() / 24); count {
	case 0:
		return "less than a day"
	case 1:
		return "1 day"
	default:
		return fmt.Sprintf("%d days", count)
	}
}
