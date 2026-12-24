package tracker

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/marker"
)

const (
	costLabel = "mendwire-costs"
	costTitle = "What Mendwire's agent costs"
	// costDays is how long the cost of one run stays in the issue, and maxRuns how
	// many of them have room there.
	costDays = 62
	maxRuns  = 700
)

// costRecord holds what each run cost. It is kept in one closed issue, because
// the job that posts the weekly summary shares nothing with the runs.
type costRecord struct {
	Runs []costOfRun `json:"runs"`
}

type costOfRun struct {
	At  time.Time `json:"at"`
	USD float64   `json:"usd"`
}

func (c *costRecord) since(start time.Time) float64 {
	sum := 0.0
	for _, run := range c.Runs {
		if !run.At.Before(start) {
			sum += run.USD
		}
	}
	return sum
}

// add takes over the cost of a run, the newest first, and drops what is too old.
// It reports whether the run is new.
func (c *costRecord) add(made costOfRun, now time.Time) bool {
	if slices.ContainsFunc(c.Runs, func(run costOfRun) bool { return run.At.Equal(made.At) }) {
		return false
	}
	c.Runs = append(c.Runs, made)
	for i, run := range c.Runs {
		if run.At.After(now) { // another job had a wrong clock; this would count for years
			c.Runs[i].At = now
		}
	}
	c.Runs = slices.DeleteFunc(c.Runs, func(run costOfRun) bool { return now.Sub(run.At) > costDays*24*time.Hour })
	slices.SortFunc(c.Runs, func(a, b costOfRun) int { return b.At.Compare(a.At) })
	for len(c.Runs) > maxRuns { // the sum stays right
		last := len(c.Runs) - 1
		c.Runs[last-1].USD += c.Runs[last].USD
		c.Runs = c.Runs[:last]
	}
	return true
}

// render returns the text of the issue.
func (c *costRecord) render(now time.Time) (string, error) {
	var out strings.Builder
	fmt.Fprintf(&out, "Last 30 days: **$%.2f**. This issue is closed because nobody has to do anything. Mendwire keeps it up to date.\n\n| Run | Cost |\n| --- | ---: |\n", c.since(now.Add(-month)))
	for _, run := range c.Runs {
		fmt.Fprintf(&out, "| %s | $%.2f |\n", run.At.Format("2006-01-02 15:04"), run.USD)
	}
	return marker.Append(out.String(), c)
}

func (t *Tracker) costs(ctx context.Context) (costRecord, *github.Issue, error) {
	var state costRecord
	issues, err := t.GitHub.Issues(ctx, t.Config.Tracker.Repository, costLabel)
	if err != nil {
		return state, nil, err
	}
	for _, issue := range issues {
		if marker.Read(issue.Body, &state) {
			return state, &issue, nil
		}
	}
	return state, nil, nil
}

// AddCost remembers what the agent cost in the run that started at a time.
// Doing it again for the same run changes nothing.
func (t *Tracker) AddCost(ctx context.Context, at time.Time, usd float64) error {
	if usd <= 0 {
		return nil
	}
	if err := t.Check(ctx); err != nil {
		return err
	}
	state, issue, err := t.costs(ctx)
	if err != nil {
		return err
	}
	now := t.Now().UTC().Truncate(time.Second)
	if !state.add(costOfRun{at.UTC().Truncate(time.Second), usd}, now) {
		return nil
	}
	text, err := state.render(now)
	if err != nil {
		return err
	}
	name := t.Config.Tracker.Repository
	if issue == nil {
		if err := t.GitHub.EnsureLabel(ctx, name, costLabel, labelColor, "What Mendwire's agent costs"); err != nil {
			return err
		}
		created, err := t.GitHub.CreateIssue(ctx, name, costTitle, text, []string{costLabel})
		if err != nil {
			return err
		}
		issue = &created
	}
	// An earlier run may have made it and not closed it.
	return t.GitHub.UpdateIssue(ctx, name, issue.Number, github.IssueChange{Body: text, State: "closed", StateReason: "completed"})
}
