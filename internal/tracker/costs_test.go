package tracker

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/githubtest"
	"github.com/yezz123/mendwire/internal/marker"
)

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

// The issue is made first and closed then, and its text says that it is closed.
func TestTheIssueAboutCostsIsClosedLater(t *testing.T) {
	t.Parallel()
	tracker, server, at := newTracker(t)
	server.Refuse = func(r *http.Request) bool { return r.Method == http.MethodPatch }
	if err := tracker.AddCost(t.Context(), at.now, 1); err == nil {
		t.Error("nothing was refused")
	}
	server.Refuse = nil
	if err := tracker.AddCost(t.Context(), at.day(1), 1); err != nil {
		t.Fatal(err)
	}
	if len(server.Issues) != 1 || server.Issues[0].State != "closed" {
		t.Errorf("%d issues, and the first is %s", len(server.Issues), server.Issues[0].State)
	}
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
