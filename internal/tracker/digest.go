package tracker

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/report"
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
	issues, err := t.issues(ctx)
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
	title = fmt.Sprintf("Mendwire week %d-W%02d", year, number)
	sum := countIssues(issues, now)
	text = sum.table(costs.since(now.Add(-month))) + t.openDigest(sum.open, now) + weaknessDigest(weaknesses, now)
	return title, text, nil
}

// Post publishes the digest as an issue and closes the earlier ones. It returns
// the address also when only the closing fails.
func (t *Tracker) Post(ctx context.Context, title, text string) (url string, err error) {
	name := t.Config.Tracker.Repository
	if err := t.GitHub.EnsureLabel(ctx, name, digestLabel, labelColor, "Weekly summary by Mendwire"); err != nil {
		return "", err
	}
	earlier, err := t.GitHub.Issues(ctx, name, digestLabel)
	if err != nil {
		return "", err
	}
	var posted github.Issue
	if i := slices.IndexFunc(earlier, func(issue github.Issue) bool { return issue.Title == title }); i >= 0 {
		posted = earlier[i] // by an earlier try of the same job
		err = t.GitHub.UpdateIssue(ctx, name, posted.Number, github.IssueChange{Body: text})
	} else {
		posted, err = t.GitHub.CreateIssue(ctx, name, title, text, []string{digestLabel})
	}
	if err != nil {
		return "", err
	}
	for _, issue := range earlier {
		if issue.State != "open" || issue.Number == posted.Number {
			continue
		}
		if err := t.GitHub.UpdateIssue(ctx, name, issue.Number, github.IssueChange{State: "closed", StateReason: "completed"}); err != nil {
			return posted.URL, fmt.Errorf("close the earlier summary: %w", err)
		}
	}
	return posted.URL, nil
}

// openItem is an open issue with the places that are not resolved.
type openItem struct {
	tracked
	places []place
	late   int // days after the deadline
}

// numbers is what the digest says about all projects together.
type numbers struct {
	open                          []openItem      // the most urgent first
	late, withoutFix, unconfirmed int             // of the open ones
	reviews                       map[string]bool // the pull requests that wait for one

	// These count places, also in issues that are closed.
	found, resolved int             // in the past week
	ages            []time.Duration // from publication to resolution, over a month
}

// countIssues goes through all issues, and sorts the open ones.
func countIssues(issues []tracked, now time.Time) numbers {
	sum := numbers{reviews: map[string]bool{}}
	for _, known := range issues {
		for _, p := range known.state.Places {
			sum.addHistory(p, known.state.Published, now)
		}
		if known.issue.State == "open" && known.state.open() {
			sum.addOpen(known, now)
		}
	}
	slices.SortStableFunc(sum.open, compareItems)
	slices.Sort(sum.ages)
	return sum
}

// addHistory counts one place of a vulnerability that was published at some
// time.
func (n *numbers) addHistory(p place, published, now time.Time) {
	if now.Sub(p.FirstSeen) <= week {
		n.found++
	}
	if p.open() || p.Accepted != "" {
		return // nobody has resolved it
	}
	if now.Sub(p.ResolvedAt) <= week {
		n.resolved++
	}
	if now.Sub(p.ResolvedAt) <= month && !published.IsZero() {
		n.ages = append(n.ages, p.ResolvedAt.Sub(published))
	}
}

// addOpen counts one issue that is not done.
func (n *numbers) addOpen(known tracked, now time.Time) {
	item := openItem{tracked: known}
	for _, p := range known.state.Places {
		if !p.open() {
			continue
		}
		item.places = append(item.places, p)
		item.late = max(item.late, p.late(now))
		if p.PullRequest != "" {
			n.reviews[p.PullRequest] = true // one can resolve many vulnerabilities
		}
	}
	n.open = append(n.open, item)
	if item.late > 0 {
		n.late++
	}
	if slices.ContainsFunc(item.places, func(p place) bool { return p.Fixed == "" }) {
		n.withoutFix++
	}
	if known.state.unconfirmed() {
		n.unconfirmed++
	}
}

// compareItems puts late issues first, then the most urgent ones, and among
// these what attackers use.
func compareItems(a, b openItem) int {
	attacked := func(item openItem) int {
		if item.state.Briefing+item.state.Exploited != "" {
			return 1
		}
		return 0
	}
	return cmp.Or(
		cmp.Compare(min(b.late, 1), min(a.late, 1)), // not by how much
		cmp.Compare(b.state.urgent().Priority, a.state.urgent().Priority),
		attacked(b)-attacked(a),
		a.state.Published.Compare(b.state.Published),
	)
}

// table shows the numbers. Some of them are only there when they are not zero.
func (n *numbers) table(cost float64) string {
	var out strings.Builder
	fmt.Fprintf(&out, "| | |\n| --- | ---: |\n| Open vulnerabilities | %d |\n", len(n.open))
	if n.late > 0 {
		fmt.Fprintf(&out, "| **Late: the deadline has passed** | **%d** |\n", n.late)
	}
	fmt.Fprintf(&out, "| Found in a project this week | %d |\n", n.found)
	fmt.Fprintf(&out, "| Resolved in a project this week | %d |\n", n.resolved)
	fmt.Fprintf(&out, "| Waiting for a review | %d |\n", len(n.reviews))
	fmt.Fprintf(&out, "| Without a published fix | %d |\n", n.withoutFix)
	if n.unconfirmed > 0 {
		fmt.Fprintf(&out, "| The agent says \"not affected\", and a person has to confirm it | %d |\n", n.unconfirmed)
	}
	if len(n.ages) > 0 {
		fmt.Fprintf(&out, "| Median time from publication to resolution, last 30 days | %s |\n", days(n.ages[len(n.ages)/2]))
	}
	if cost > 0 {
		fmt.Fprintf(&out, "| Cost of the agent, last 30 days | $%.2f |\n", cost)
	}
	return out.String()
}

// openDigest lists the first open issues.
func (t *Tracker) openDigest(open []openItem, now time.Time) string {
	if len(open) == 0 {
		return "\nNo vulnerability is open.\n"
	}
	heading := "Open, most urgent first"
	if open[0].late > 0 {
		heading = "Open, late ones first"
	}
	var rows []string
	for _, item := range open[:min(len(open), digestLimit)] {
		rows = append(rows, fmt.Sprintf("| %s | %s | %s | %s | %s |\n",
			report.Link(item.issue.Title, item.issue.URL), item.priority(), deadline(item.due(), item.late), item.published(now), t.projects(item.places)))
	}
	table, left := fit(rows, maxList)
	return fmt.Sprintf("\n### %s\n\n| Vulnerability | Priority | Due | Published | Projects |\n| --- | --- | --- | --- | --- |\n", heading) +
		table + others(len(open)-len(rows)+left)
}

// others points to the issues that a table has no room for.
func others(count int) string {
	if count == 0 {
		return ""
	}
	return fmt.Sprintf("\nand %d more in the open issues.\n", count)
}

func (i openItem) priority() string {
	text := i.state.urgent().Priority.String()
	if i.state.Exploited != "" {
		text += ", attackers use it"
	}
	if i.state.Briefing != "" {
		text += ", " + report.Link("urgent", i.state.Briefing)
	}
	return text
}

// due is the first deadline of the places, or zero without one.
func (i openItem) due() time.Time {
	var first time.Time
	for _, p := range i.places {
		if first.IsZero() || !p.Due.IsZero() && p.Due.Before(first) {
			first = p.Due
		}
	}
	return first
}

func (i openItem) published(now time.Time) string {
	if i.state.Published.IsZero() {
		return "unknown"
	}
	return days(now.Sub(i.state.Published)) + " ago"
}

// projects names the repositories of some places, with their pull requests and
// owners.
func (t *Tracker) projects(places []place) string {
	var names []string
	for _, p := range places {
		name := report.Escape(p.Repository)
		if p.PullRequest != "" {
			name = report.Link(p.Repository, p.PullRequest)
		}
		if owner := t.Config.Owner(p.Repository); owner != "" {
			name += " (" + report.Escape(owner) + ")"
		}
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return report.Some(names, maxNames)
}

// deadline says when something is due, or how late it is.
func deadline(due time.Time, late int) string {
	switch {
	case late > 0:
		return "**" + days(time.Duration(late)*24*time.Hour) + " late**"
	case due.IsZero():
		return ""
	default:
		return due.Format(time.DateOnly)
	}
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
