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

func (c costRecord) since(start time.Time) float64 {
	sum := 0.0
	for _, run := range c.Runs {
		if !run.At.Before(start) {
			sum += run.USD
		}
	}
	return sum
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
	at = at.UTC().Truncate(time.Second)
	if slices.ContainsFunc(state.Runs, func(run costOfRun) bool { return run.At.Equal(at) }) {
		return nil
	}
	now := t.Now().UTC().Truncate(time.Second)
	state.Runs = append(state.Runs, costOfRun{at, usd})
	for i, run := range state.Runs {
		if run.At.After(now) { // another job had a wrong clock; this would count for years
			state.Runs[i].At = now
		}
	}
	state.Runs = slices.DeleteFunc(state.Runs, func(run costOfRun) bool { return now.Sub(run.At) > costDays*24*time.Hour })
	slices.SortFunc(state.Runs, func(a, b costOfRun) int { return b.At.Compare(a.At) })
	for len(state.Runs) > maxRuns { // the sum stays right
		last := len(state.Runs) - 1
		state.Runs[last-1].USD += state.Runs[last].USD
		state.Runs = state.Runs[:last]
	}

	var out strings.Builder
	fmt.Fprintf(&out, "Last 30 days: **$%.2f**. This issue is closed because nobody has to do anything. Mendwire keeps it up to date.\n\n| Run | Cost |\n| --- | ---: |\n", state.since(now.Add(-month)))
	for _, run := range state.Runs {
		fmt.Fprintf(&out, "| %s | $%.2f |\n", run.At.Format("2006-01-02 15:04"), run.USD)
	}
	text, err := marker.Append(out.String(), state)
	if err != nil {
		return err
	}
	name := t.Config.Tracker.Repository
	if issue != nil {
		return t.GitHub.UpdateIssue(ctx, name, issue.Number, github.IssueChange{Body: text})
	}
	if err := t.GitHub.EnsureLabel(ctx, name, costLabel, labelColor, "What Mendwire's agent costs"); err != nil {
		return err
	}
	created, err := t.GitHub.CreateIssue(ctx, name, costTitle, text, []string{costLabel})
	if err != nil {
		return err
	}
	return t.GitHub.UpdateIssue(ctx, name, created.Number, github.IssueChange{State: "closed", StateReason: "completed"})
}
