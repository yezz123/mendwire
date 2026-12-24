package tracker

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/githubtest"
	"github.com/yezz123/mendwire/internal/marker"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/publish"
	"github.com/yezz123/mendwire/internal/scan"
	"github.com/yezz123/mendwire/internal/triage"
)

// spread returns a run in which many projects have the same vulnerability.
func spread(projects int, found model.Finding, answers ...triage.Answer) bundle.Bundle {
	var run bundle.Bundle
	for i := range projects {
		one := checked([]model.Finding{found}, answers...).Repositories[0]
		one.Name = fmt.Sprintf("acme/project-%03d", i)
		run.Repositories = append(run.Repositories, one)
	}
	return run
}

// GitHub refuses a text that is too long, and the fake server does it too.
func TestAnIssueAboutManyProjectsFits(t *testing.T) {
	t.Parallel()
	high := finding("CVE-2026-1", model.SeverityHigh)
	found := answered(high, triage.NotAffected, triage.Proof{Search: "ui"}, triage.Proof{File: "src/a.py", Line: 7})
	found.Reason = strings.Repeat("No code of the project imports it. ", 15)
	for _, projects := range []int{5, 30, 80} {
		t.Run(strconv.Itoa(projects), func(t *testing.T) {
			t.Parallel()
			tracker, server, at := newTracker(t)
			tracker.Config.Triage.Mode = config.TriageSuggest
			if got := sync(t, tracker, spread(projects, high, found)); got != (Summary{Created: 1}) {
				t.Fatalf("summary = %+v", got)
			}
			issue := server.Issues[0]
			if rows, answers := strings.Count(issue.Body, "open since 2026-12-01"), strings.Count(issue.Body, ": not affected"); rows != projects || answers != projects {
				t.Errorf("%d rows and %d answers in:\n%s", rows, answers, issue.Body)
			}
			if inFull := strings.Contains(issue.Body, "No code of the project"); inFull != (projects == 5) {
				t.Errorf("with reasons: %t", inFull)
			}

			at.now = at.now.AddDate(0, 0, 1)
			if got := sync(t, tracker, spread(projects, high)); got != (Summary{}) || !strings.HasSuffix(issue.Title, "(low)") {
				t.Errorf("a run without new answers: %+v, issue %q", got, issue.Title)
			}
			if got := sync(t, tracker, spread(projects, high, found)); got != (Summary{}) {
				t.Errorf("the same answers again: %+v", got)
			}
		})
	}
}

// The record has the last run of each project, as long as there is room for it.
// Without it, late results still open nothing again.
func TestRunsLeaveRoomForTheProjects(t *testing.T) {
	t.Parallel()
	for projects, runs := range map[int]bool{100: true, 180: false} {
		t.Run(strconv.Itoa(projects), func(t *testing.T) {
			t.Parallel()
			tracker, server, at := newTracker(t)
			found := finding("CVE-2026-1", model.SeverityHigh)
			run, late := spread(projects, found), spread(projects, found)
			late.StartedAt = at.now
			for _, tt := range []struct {
				solved int
				want   Summary
			}{{0, Summary{Created: 1}}, {1, Summary{Updated: 1}}, {20, Summary{Updated: 1}}} {
				at.now = at.now.Add(time.Hour)
				for i := range tt.solved {
					run.Repositories[i].Scan.Findings = nil
				}
				if got := sync(t, tracker, run); got != tt.want {
					t.Errorf("%d are solved: %+v", tt.solved, got)
				}
				issue := server.Issues[0]
				if left, has := strings.Count(issue.Body, "open since 2026-12-01"), strings.Contains(issue.Body, `"run":`); left != projects-tt.solved || has != runs {
					t.Errorf("%d are solved, and %d are open; with runs: %t", tt.solved, left, has)
				}
				for name, again := range map[string]bundle.Bundle{"nothing is new": run, "late results": late} {
					if got := sync(t, tracker, again); got != (Summary{}) {
						t.Errorf("%d are solved, and %s: %+v", tt.solved, name, got)
					}
				}
			}
		})
	}
}

func TestAnIssueAboutManyProjectsCanBeClosed(t *testing.T) {
	t.Parallel()
	const projects = 140
	high := finding("CVE-2026-1", model.SeverityHigh)
	accepted := strings.Repeat("Nobody calls it. ", 20)
	for name, tt := range map[string]struct {
		reason string
		runs   []int // how many projects are done after each
		want   string
	}{
		"resolved":         {"", []int{projects - 1, projects}, "resolved on 2026-12-10"},
		"accepted":         {accepted, []int{projects - 1, projects}, "accepted on 2026-12-10"},
		"accepted at once": {accepted, []int{projects}, "accepted on 2026-12-10"}, // no row has to stay, but the title needs one
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tracker, server, at := newTracker(t)
			sync(t, tracker, spread(projects, high))
			issue := server.Issues[0]
			at.now = at.now.AddDate(0, 0, 9)
			for _, done := range tt.runs {
				run := spread(projects, high)
				for i := range run.Repositories[:done] {
					run.Repositories[i].Scan.Findings = nil
					if tt.reason != "" {
						run.Repositories[i].Scan.Ignored = []scan.Ignored{{Finding: high, Reason: tt.reason}}
					}
				}
				sync(t, tracker, run)
				if left := strings.Count(issue.Body, "open since 2026-12-01"); left != projects-done || (issue.State == "open") != (left > 0) {
					t.Errorf("%d of %d are done, and %d are open in an issue that is %s", done, projects, left, issue.State)
				}
			}
			requireText(t, issue.Title, "CVE-2026-1 in @acme/ui (high)")
			requireText(t, issue.Body, "**Priority: high**", tt.want)
		})
	}
}

func TestAnIssueWithALongSummaryFits(t *testing.T) {
	t.Parallel()
	tracker, server, _ := newTracker(t)
	high := finding("CVE-2026-1", model.SeverityHigh)
	high.Advisory.Summary = strings.Repeat("a", 70_000)
	if got := sync(t, tracker, checked([]model.Finding{high})); got != (Summary{Created: 1}) {
		t.Fatalf("summary = %+v", got)
	}
	requireText(t, server.Issues[0].Body, strings.Repeat("a", maxSummary-1)+"…\n")
}

func TestTooManyPlacesAreAClearError(t *testing.T) {
	t.Parallel()
	tracker, server, _ := newTracker(t)
	run := spread(300, finding("CVE-2026-1", model.SeverityCritical))
	tool := finding("CVE-2026-2", model.SeverityHigh)
	tool.Component.Scope = model.ScopeDevelopment
	for i := range run.Repositories {
		run.Repositories[i].Scan.Findings = append(run.Repositories[i].Scan.Findings, tool)
	}
	run.Repositories[0].Scan.Findings = append(run.Repositories[0].Scan.Findings, finding("CVE-2026-3", model.SeverityHigh))
	got, err := tracker.Sync(t.Context(), run, nil)
	if err == nil || err.Error() != "CVE-2026-1: an issue has no room for 300 places" {
		t.Errorf("error = %v", err)
	}
	if got != (Summary{Created: 1, OnlyInTools: 1}) || len(server.Issues) != 1 {
		t.Errorf("the other vulnerabilities: %+v", got)
	}
}

func TestADigestOfManyProjectsFits(t *testing.T) {
	t.Parallel()
	tracker, server, at := newTracker(t)
	for i := range 2 * digestLimit {
		known := record{ID: fmt.Sprintf("CVE-2026-%04d", i)}
		for j := range 90 {
			name := fmt.Sprintf("acme/%s-%03d", strings.Repeat("a-long-name", 5), j)
			known.Places = append(known.Places, place{Repository: name, FirstSeen: at.now, Fixed: "1.0.1", Priority: model.SeverityHigh, PullRequest: "https://github.com/" + name + "/pull/7"})
		}
		keep(t, server, "open", known)
	}
	for i := range 400 {
		known := weaknessRecord{Tool: "zizmor", Project: place{Repository: fmt.Sprintf("acme/project-%03d", i)}}
		text, err := marker.Append("", known)
		if err != nil {
			t.Fatal(err)
		}
		server.Issues = append(server.Issues, &githubtest.Issue{Number: 100 + i, Title: known.title(), Body: text, State: "open", Names: []string{weaknessLabel}})
	}
	title, text, err := tracker.Digest(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tracker.Post(t.Context(), title, text); err != nil {
		t.Errorf("%d bytes: %v", len(text), err)
	}
	requireText(t, text, "-009](https://github.com/acme/", ", and 80 more |\n", " more in the open issues.\n")
	if strings.Contains(text, "-010](") || strings.Count(text, " more in the open issues.\n") != 2 {
		t.Errorf("digest:\n%s", text)
	}
}

func TestAReplyAboutManyProjectsFits(t *testing.T) {
	t.Parallel()
	high := finding("CVE-2026-1", model.SeverityHigh)
	found := answered(high, triage.Affected, triage.Proof{File: "src/a.py", Line: 7})
	found.Reason = strings.Repeat("The server passes the text of a visitor to it. ", 14)
	failed := spread(700, high)
	for i := range failed.Repositories {
		failed.Repositories[i].Error = strings.Repeat("the project could not be fetched ", 5)
	}
	failed.Repositories[0].Error = strings.Repeat("one long problem ", 5_000)
	for name, tt := range map[string]struct {
		run  bundle.Bundle
		want []string
	}{
		"with answers":      {spread(200, high, found), []string{"### acme/project-000: affected", "This comment has no room for ", " more answers. To see more, name one project.\n"}},
		"with problems":     {failed, []string{"**Problem with acme/project-000:** one long problem", "**Problem with acme/project-001:** the project", "This comment has no room for ", " more problems.\n"}},
		"without a finding": {spread(4_000, model.Finding{}), []string{"I looked in acme/project-000, ", "acme/project-009, and 3990 more and found no"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tracker, server, _ := newTracker(t)
			issue := &githubtest.Issue{Number: 1, Title: "Is ui safe?", Names: []string{TriageLabel}}
			server.Issues = []*githubtest.Issue{issue}
			if err := tracker.Answer(t.Context(), Request{Number: 1}, tt.run.Repositories); err != nil {
				t.Fatal(err)
			}
			if len(issue.Comments) != 1 || slices.Contains(issue.Names, TriageLabel) {
				t.Fatalf("%d comments, labels %v", len(issue.Comments), issue.Names)
			}
			requireText(t, issue.Comments[0].Body, tt.want...)
		})
	}
}

// The text of a workaround is also in the results of the run.
func TestLongWorkaroundsAreLeftOutFirst(t *testing.T) {
	t.Parallel()
	tracker, server, _ := newTracker(t)
	run := spread(7, finding("CVE-2026-1", model.SeverityHigh))
	var published []publish.Result
	for _, repository := range run.Repositories {
		published = append(published, publish.Result{
			Repository: repository.Name, Ecosystem: "npm", Package: "@acme/ui", Workaround: "CVE-2026-1", Change: strings.Repeat("+// a line\n", 900),
		})
	}
	sync(t, tracker, run, published...)
	if text := server.Issues[0].Body; strings.Contains(text, "a line") || strings.Contains(text, "workaround below") || strings.Count(text, "open since") != 7 {
		t.Errorf("issue:\n%s", text)
	}
}

// A public project has no pull request with a workaround, so the issue is the
// only place that shows it.
func TestAnIssueShowsEveryWorkaround(t *testing.T) {
	t.Parallel()
	tracker, server, _ := newTracker(t)
	ui := finding("CVE-2026-1", model.SeverityHigh)
	docs, api := ui, ui
	docs.Component.Path, api.Component.Name = "docs/package-lock.json", "@acme/api"
	workaround := func(name, change string) publish.Result {
		return publish.Result{Repository: "acme/web", Ecosystem: "npm", Package: name, Workaround: "CVE-2026-1", Change: change}
	}
	sync(t, tracker, checked([]model.Finding{ui, docs, api}), workaround("@acme/ui", "+no ui"), workaround("@acme/api", "+no api"))
	text := server.Issues[0].Body
	if strings.Count(text, "temporary workaround below") != 3 || strings.Count(text, "```diff\n+no ui\n```") != 1 || strings.Count(text, "```diff\n+no api\n```") != 1 {
		t.Errorf("issue:\n%s", text)
	}
}
