package tracker

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/githubtest"
	"github.com/yezz123/mendwire/internal/marker"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/publish"
)

func TestDeadlines(t *testing.T) {
	t.Parallel()
	start := time.Date(2026, 12, 1, 6, 0, 0, 0, time.UTC)
	day := func(n int) time.Time { return start.AddDate(0, 0, n) }
	tests := []struct {
		name string
		days []int // what the priority allows, one entry for each day
		want string
	}{
		{"stays", []int{30, 30, 30}, "2026-12-31"},
		{"gets more urgent", []int{30, 30, 3}, "2026-12-06"},
		{"gets a little more urgent near the end", []int{3, 3, 2}, "2026-12-04"},
		{"gets less urgent", []int{3, 30}, "2026-12-31"},
		{"needs no deadline any more", []int{30, 0}, ""},
		{"needs one later", []int{0, 0, 7}, "2026-12-10"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p := place{FirstSeen: start}
			for i, days := range tt.days {
				p.schedule(days, day(i))
			}
			got := ""
			if !p.Due.IsZero() {
				got = p.Due.Format(time.DateOnly)
			}
			if got != tt.want {
				t.Errorf("due = %q, want %q", got, tt.want)
			}
			if got != "" && (p.late(p.Due.Add(23*time.Hour)) != 0 || p.late(p.Due.Add(24*time.Hour)) != 1) {
				t.Error("the last day has to count as in time")
			}
		})
	}
}

func TestLateOnesComeFirstInTheDigest(t *testing.T) {
	t.Parallel()
	tracker, server, at := newTracker(t)
	tracker.Config.Repositories = []config.Repository{{Name: "acme/web", Owner: "sam"}}
	exploited := finding("CVE-2026-1", model.SeverityLow)
	exploited.Advisory.Exploited = &model.Exploited{Added: "2026-12-01"}
	exploited.Component.Scope = model.ScopeDevelopment // so its priority is only high
	critical := finding("CVE-2026-2", model.SeverityCritical)
	run := results(map[string][]model.Finding{"acme/web": {critical, exploited}})
	sync(t, tracker, run)
	at.now = at.now.AddDate(0, 0, 5)
	sync(t, tracker, run)
	for _, issue := range server.Issues {
		if !strings.Contains(issue.Body, "| 2026-12-04 |") && !strings.Contains(issue.Body, "| 2026-12-08 |") {
			t.Errorf("no deadline in:\n%s", issue.Body)
		}
	}
	_, text, err := tracker.Digest(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	requireText(t, text, "| **Late: the deadline has passed** | **1** |", "Open, late ones first", "| **2 days late** |", "| 2026-12-08 |", "acme/web (sam)")
	if strings.Index(text, "CVE-2026-1") > strings.Index(text, "CVE-2026-2") {
		t.Errorf("the late one is not first:\n%s", text)
	}
}

func TestOwnersAreAssigned(t *testing.T) {
	t.Parallel()
	tracker, server, at := newTracker(t)
	tracker.Config.Repositories = []config.Repository{{Name: "acme/web", Owner: "sam"}, {Name: "acme/api", Owner: "kim"}, {Name: "acme/gone", Owner: "zed"}}
	high := finding("CVE-2026-1", model.SeverityHigh)
	sync(t, tracker, results(map[string][]model.Finding{"acme/web": {high}}))
	if got := server.Issues[0].Assignees; !slices.Equal(got, []string{"sam"}) {
		t.Errorf("assignees = %v", got)
	}

	server.Issues[0].Assignees = []string{"someone"} // a person gave it to somebody else
	at.now = at.now.AddDate(0, 0, 1)
	another := high
	another.Component.Path = "docs/package-lock.json"
	both := results(map[string][]model.Finding{"acme/web": {high, another}, "acme/api": {high}})
	sync(t, tracker, both)
	sync(t, tracker, both)
	if got := server.Issues[0].Assignees; !slices.Equal(got, []string{"someone", "kim"}) {
		t.Errorf("assignees = %v", got)
	}

	server.Strangers = []string{"sam", "kim"} // the issue is still there
	if got := sync(t, tracker, results(map[string][]model.Finding{"acme/web": {finding("CVE-2026-2", model.SeverityHigh)}})); got.Created != 1 {
		t.Errorf("summary = %+v", got)
	}
}

func TestIssuesSayThatTheChecksFail(t *testing.T) {
	t.Parallel()
	tracker, server, _ := newTracker(t)
	run := results(map[string][]model.Finding{"acme/web": {finding("CVE-2026-1", model.SeverityHigh)}})
	pull := publish.Result{Repository: "acme/web", Ecosystem: "npm", Package: "@acme/ui", URL: "https://github.test/pull/7", ChecksFail: true}
	sync(t, tracker, run, pull)
	requireText(t, server.Issues[0].Body, "which fails the project's own checks")
	pull.ChecksFail = false
	sync(t, tracker, run, pull)
	if strings.Contains(server.Issues[0].Body, "own checks") {
		t.Errorf("still failing:\n%s", server.Issues[0].Body)
	}
}

func TestCosts(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tracker, server, at := newTracker(t)
	add := func(usd float64) {
		t.Helper()
		if err := tracker.AddCost(ctx, at.now, usd); err != nil {
			t.Fatal(err)
		}
	}
	if add(0); len(server.Issues) != 0 {
		t.Error("a run without a cost made an issue")
	}
	add(1.25)
	add(1.25) // a job that ran again
	at.now = at.now.AddDate(0, 0, 25)
	add(0.50)
	_, text, err := tracker.Digest(ctx)
	if err != nil || !strings.Contains(text, "| Cost of the agent, last 30 days | $1.75 |") {
		t.Errorf("%v\n%s", err, text)
	}
	at.now = at.now.AddDate(0, 0, 40)
	add(0.10)
	var state costRecord
	if len(server.Issues) != 1 || server.Issues[0].State != "closed" || !marker.Read(server.Issues[0].Body, &state) || len(state.Runs) != 2 {
		t.Errorf("issues = %d, runs = %+v", len(server.Issues), state.Runs)
	}
	requireText(t, server.Issues[0].Body, "Last 30 days: **$0.10**")
}

// Every request in an issue is a run, too.
func TestCostsOfManyRunsFit(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	tracker, server, at := newTracker(t)
	var state costRecord
	for i := range 2 * maxRuns {
		state.Runs = append(state.Runs, costOfRun{at.now.Add(-time.Duration(i+1) * 15 * time.Minute), 123.25})
	}
	text, err := marker.Append("", state)
	if err != nil {
		t.Fatal(err)
	}
	server.Issues = []*githubtest.Issue{{Number: 1, Title: costTitle, Body: text, State: "closed", Names: []string{costLabel}}}
	if err := tracker.AddCost(ctx, at.now, 123.25); err != nil {
		t.Fatal(err)
	}
	kept, _, err := tracker.costs(ctx)
	if want := 123.25 * (2*maxRuns + 1); err != nil || len(kept.Runs) != maxRuns || kept.since(at.now.Add(-month)) != want {
		t.Errorf("%d runs for $%.2f, want $%.2f, %v", len(kept.Runs), kept.since(at.now.Add(-month)), want, err)
	}
}

// The start of a run comes from another job, whose clock can be wrong.
func TestCostsFromTheFutureDoNotCountForYears(t *testing.T) {
	t.Parallel()
	tracker, server, at := newTracker(t)
	server.Issues = []*githubtest.Issue{{Number: 1, State: "closed", Names: []string{costLabel}, Body: `<!-- mendwire {"runs":[{"at":"2028-01-01T00:00:00Z","usd":40}]} -->`}}
	issue := server.Issues[0]
	add := func(start time.Time, want string) {
		t.Helper()
		if err := tracker.AddCost(t.Context(), start, 2); err != nil {
			t.Fatal(err)
		}
		requireText(t, issue.Body, "Last 30 days: **$"+want+"**")
	}
	add(at.day(1_000), "42.00")
	requireText(t, issue.Body, "| 2026-12-01 06:00 | $40.00 |\n", "| 2026-12-01 06:00 | $2.00 |\n")
	at.now = at.now.AddDate(0, 0, 31)
	add(at.now, "2.00")
	at.now = at.now.AddDate(0, 0, 40)
	add(at.now, "2.00")
	if strings.Contains(issue.Body, "$40.00") {
		t.Errorf("old runs are still there:\n%s", issue.Body)
	}
}
