package tracker

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/githubtest"
	"github.com/yezz123/mendwire/internal/marker"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/scan"
	"github.com/yezz123/mendwire/internal/triage"
)

// day returns the start of a day before or after today.
func (c *clock) day(n int) time.Time { return c.now.Truncate(24*time.Hour).AddDate(0, 0, n) }

// keep puts an issue with a record into the tracker. Its title is the ID.
func keep(t *testing.T, server *githubtest.Server, state string, known record) {
	t.Helper()
	text, err := marker.Append("", known)
	if err != nil {
		t.Fatal(err)
	}
	server.Issues = append(server.Issues, &githubtest.Issue{Number: len(server.Issues) + 1, Title: known.ID, Body: text, State: state, Names: []string{issueLabel}})
}

func TestDigestOfALongTime(t *testing.T) {
	t.Parallel()
	tracker, server, at := newTracker(t)
	tracker.Config.Tracker.NewIssues = 100
	var all []model.Finding
	for i := range 4 + digestLimit + 1 {
		all = append(all, finding(fmt.Sprintf("CVE-2026-%d", i), model.SeverityHigh))
	}

	sync(t, tracker, checked(all))
	at.now = at.now.AddDate(0, 0, 1) // 11 days after publication, two are resolved
	sync(t, tracker, checked(all[2:]))
	at.now = at.now.AddDate(0, 0, 97) // 108 days after publication, one more, and one is accepted
	last := checked(all[4:])
	last.Repositories[0].Scan.Ignored = []scan.Ignored{{Finding: all[3], Reason: "not used"}}
	sync(t, tracker, last)
	at.now = at.now.AddDate(0, 0, 2)

	_, text, err := tracker.Digest(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	// The first two do not change the median any more, and nobody has resolved
	// the accepted one.
	requireText(t, text, "| Open vulnerabilities | 26 |", "| Found in a project this week | 0 |", "| Resolved in a project this week | 1 |",
		"| Median time from publication to resolution, last 30 days | 108 days |", "\nand 1 more in the open issues.\n")
	if rows := strings.Count(text, "https://github.test/issues/"); rows != digestLimit || len(server.Issues) != len(all) {
		t.Errorf("%d rows for %d issues in:\n%s", rows, len(server.Issues), text)
	}
}

func TestDigestOrder(t *testing.T) {
	t.Parallel()
	tracker, server, at := newTracker(t)
	item := func(id string, priority model.Severity, due, published int, exploited string) record {
		return record{ID: id, Exploited: exploited, Published: at.day(published), Places: []place{
			{Repository: "acme/web", FirstSeen: at.day(-30), Due: at.day(due), Priority: priority},
		}}
	}
	want := []record{
		item("late", model.SeverityHigh, -1, -30, ""),
		item("very late", model.SeverityMedium, -9, -30, ""),
		item("critical", model.SeverityCritical, 5, -30, ""),
		item("attacked", model.SeverityHigh, 5, -30, "2026-11-30"),
		item("old", model.SeverityHigh, 5, -60, ""),
		item("new", model.SeverityHigh, 5, -30, ""),
	}
	for _, known := range want { // GitHub lists the last one first
		keep(t, server, "open", known)
	}
	_, text, err := tracker.Digest(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	last := 0
	for _, known := range want {
		position := strings.Index(text, "| "+known.ID+" |")
		if position <= last {
			t.Errorf("%q is not in its place in:\n%s", known.ID, text)
		}
		last = position
	}
}

func TestDigestRows(t *testing.T) {
	t.Parallel()
	tracker, server, at := newTracker(t)
	tracker.Config.Repositories = []config.Repository{{Name: "acme/api", Owner: "kim"}}
	due := func(repository string, days int) place {
		return place{Repository: repository, FirstSeen: at.day(-4), Due: at.day(days), Priority: model.SeverityHigh}
	}
	never, resolved := due("acme/web", 0), due("acme/api", 2)
	never.Due, resolved.ResolvedAt = time.Time{}, at.now
	tests := []struct {
		name   string
		places []place
		want   string
	}{
		{"two projects", []place{due("acme/web", 9), due("acme/api", 4)}, "2026-12-05 | unknown | acme/web, acme/api (kim)"},
		{"two files in a project", []place{due("acme/web", 9), due("acme/web", 9)}, "2026-12-10 | unknown | acme/web"},
		{"late in two places", []place{due("acme/web", -3), due("acme/web", -1)}, "**3 days late** | unknown | acme/web"},
		{"one place without a deadline", []place{due("acme/web", 9), never}, "2026-12-10 | unknown | acme/web"},
		{"one place is resolved", []place{due("acme/web", 9), resolved}, "2026-12-10 | unknown | acme/web"},
	}
	for _, tt := range tests {
		keep(t, server, "open", record{ID: tt.name, Places: tt.places})
	}
	_, text, err := tracker.Digest(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range tests {
		requireText(t, text, "| "+tt.name+" | high | "+tt.want+" |\n")
	}
}

func TestDigestNumbers(t *testing.T) {
	t.Parallel()
	tracker, server, at := newTracker(t)
	for _, age := range []int{40, 2, 5} { // days from publication to resolution
		keep(t, server, "closed", record{ID: "resolved", Published: at.day(-6 - age), Places: []place{{FirstSeen: at.day(-8), ResolvedAt: at.day(-6)}}})
	}
	open := place{Repository: "acme/web", FirstSeen: at.day(-6)}
	keep(t, server, "closed", record{ID: "closed by a person", Places: []place{open}})
	for _, verdict := range []triage.Verdict{triage.NotAffected, triage.NotSure} {
		found := answer{Repository: "acme/web", Verdict: verdict}
		keep(t, server, "open", record{ID: string(verdict), Places: []place{open}, Answers: []answer{found}})
	}
	_, text, err := tracker.Digest(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	requireText(t, text, "| Open vulnerabilities | 2 |", "| Found in a project this week | 3 |", "| Resolved in a project this week | 3 |",
		`| The agent says "not affected", and a person has to confirm it | 1 |`, "| Median time from publication to resolution, last 30 days | 5 days |")
	if strings.Contains(text, "closed by a person") {
		t.Errorf("a closed issue is listed:\n%s", text)
	}
}

// A person has decided about a closed issue. One pull request can resolve
// several vulnerabilities, and one vulnerability can be in several files.
func TestDigestCountsWhatIsLeftToDo(t *testing.T) {
	t.Parallel()
	tracker, server, _ := newTracker(t)
	waiting := place{Repository: "acme/web", Fixed: "1.0.1", PullRequest: "https://github.test/pull/7"}
	other := place{Repository: "acme/api", Fixed: "1.0.1", PullRequest: "https://github.test/pull/8"}
	never := place{Repository: "acme/web"}
	keep(t, server, "closed", record{ID: "CVE-2026-1", Places: []place{never, {Fixed: "1.0.1", PullRequest: "https://github.test/pull/6"}}})
	keep(t, server, "open", record{ID: "CVE-2026-2", Places: []place{never, never}})
	keep(t, server, "open", record{ID: "CVE-2026-3", Places: []place{waiting, waiting, other}})
	keep(t, server, "open", record{ID: "CVE-2026-4", Places: []place{waiting}})
	_, text, err := tracker.Digest(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	requireText(t, text, "| Open vulnerabilities | 3 |", "| Waiting for a review | 2 |", "| Without a published fix | 1 |")
}
