package tracker

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/githubtest"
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
		{"gets a little less urgent late", []int{0, 0, 7, 8}, "2026-12-10"}, // 8 days from the first one are less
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

// The owner may get access to the tracker later than the project gets an issue.
func TestAnOwnerGetsAccessLater(t *testing.T) {
	t.Parallel()
	begin := func(t *testing.T) (run bundle.Bundle, server *githubtest.Server, want func(when string, summary Summary, assignees ...string)) {
		t.Helper()
		tracker, server, at := newTracker(t)
		tracker.Config.Repositories = []config.Repository{{Name: "acme/web", Owner: "sam"}}
		run = files(unsafe("unpinned-uses", "a.yml", model.SeverityHigh))
		run.Repositories[0].Scan.Findings = []model.Finding{finding("CVE-2026-1", model.SeverityHigh)}
		want = func(when string, summary Summary, assignees ...string) {
			t.Helper()
			if got := sync(t, tracker, run); got != summary {
				t.Errorf("%s: %+v", when, got)
			}
			for _, issue := range server.Issues {
				if !slices.Equal(issue.Assignees, assignees) {
					t.Errorf("%s: %s is assigned to %v", when, issue.Title, issue.Assignees)
				}
			}
			at.now = at.now.AddDate(0, 0, 1)
		}
		asked := 0
		server.Strangers = []string{"sam"}
		server.Refuse = func(r *http.Request) bool {
			if strings.HasSuffix(r.URL.Path, "/assignees/sam") {
				asked++
			}
			return false
		}
		want("without access", Summary{Created: 2})
		if asked != 1 {
			t.Errorf("asked %d times about the access", asked)
		}
		want("still without access", Summary{})
		server.Strangers = nil
		return run, server, want
	}
	t.Run("the issues are open", func(t *testing.T) {
		t.Parallel()
		_, server, want := begin(t)
		want("with access", Summary{Updated: 2}, "sam")
		for _, issue := range server.Issues {
			issue.Assignees = nil // by a person
		}
		want("after a person took it off", Summary{})
	})
	t.Run("a person closed them", func(t *testing.T) {
		t.Parallel()
		run, server, want := begin(t)
		for _, issue := range server.Issues {
			issue.State, issue.ClosedAt = "closed", new(time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC))
		}
		want("nothing new", Summary{})
		found := &run.Repositories[0]
		found.Scan.Findings[0].Advisory.Exploited = &model.Exploited{Added: "2026-12-03"}
		found.Weaknesses.Found = append(found.Weaknesses.Found, unsafe("unpinned-uses", "b.yml", model.SeverityHigh))
		want("open again", Summary{Updated: 2}, "sam")
	})
	t.Run("a person asks about one", func(t *testing.T) {
		t.Parallel()
		tracker, server, _ := newTracker(t)
		tracker.Config.Repositories = []config.Repository{{Name: "acme/web", Owner: "sam"}}
		server.Strangers = []string{"sam"}
		run := checked([]model.Finding{finding("CVE-2026-1", model.SeverityHigh)})
		sync(t, tracker, run)
		server.Strangers = nil
		refresh(t, tracker, 1, run)
		if got := server.Issues[0].Assignees; !slices.Equal(got, []string{"sam"}) {
			t.Errorf("assigned to %v", got)
		}
	})
	t.Run("they are resolved", func(t *testing.T) {
		t.Parallel()
		run, _, want := begin(t)
		run.Repositories[0].Scan.Findings, run.Repositories[0].Weaknesses.Found = nil, nil
		want("nothing left", Summary{Closed: 2})
	})
}

func TestIssuesSayThatTheChecksFail(t *testing.T) {
	t.Parallel()
	tracker, server, _ := newTracker(t)
	run := results(map[string][]model.Finding{"acme/web": {finding("CVE-2026-1", model.SeverityHigh)}})
	pull := publish.Result{Repository: "acme/web", Ecosystem: "npm", Package: "@acme/ui", URL: "https://github.test/pull/7", ChecksFail: true}
	sync(t, tracker, run, pull)
	requireText(t, server.Issues[0].Body, "which failed the project's own checks")
	pull.ChecksFail = false
	sync(t, tracker, run, pull)
	if strings.Contains(server.Issues[0].Body, "own checks") {
		t.Errorf("still failing:\n%s", server.Issues[0].Body)
	}
}
