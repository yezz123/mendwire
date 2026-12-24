package tracker

import (
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/scan"
	"github.com/yezz123/mendwire/internal/triage"
)

// A lock file can hold several versions of a package. One of them often belongs
// to a tool, and it must not hide the one that the project runs.
func TestTheMostUrgentVersionHasTheRow(t *testing.T) {
	t.Parallel()
	used := finding("CVE-2026-1", model.SeverityCritical)
	used.Component.Version, used.Component.Scope = "1.2.5", model.ScopeRuntime
	tool := used
	tool.Component.Version, tool.Component.Scope, tool.FixedVersion = "0.0.8", model.ScopeDevelopment, "0.2.4"
	otherTool := tool
	otherTool.Component.Version = "0.0.9"
	lower := used // as when only a report from another tool calls it critical
	lower.Component.Path, lower.Advisory.Severity = "docs/package-lock.json", model.SeverityHigh

	for name, tt := range map[string]struct {
		findings []model.Finding
		answers  []triage.Answer
		summary  Summary
		want     []string
	}{
		"a tool has another version": {
			findings: []model.Finding{used, tool},
			summary:  Summary{Created: 1},
			want:     []string{"**Priority: critical**", "| `@acme/ui@1.2.5` | package-lock.json | `1.0.1` | 2026-12-08 | open since 2026-12-01 |\n"},
		},
		"both can wait, but only one belongs to a tool": {
			findings: []model.Finding{tool, used},
			answers:  []triage.Answer{answered(used, triage.NotAffected, triage.Proof{Search: "ui"})},
			summary:  Summary{Created: 1},
			want:     []string{"**Priority: low**, because it does not seem to affect the project", "| `@acme/ui@1.2.5` | package-lock.json | `1.0.1` |  |"},
		},
		"another file has a lower rating": {
			findings: []model.Finding{used, lower},
			summary:  Summary{Created: 1},
			want:     []string{"**Priority: critical**, because this is the official rating. Details:"},
		},
		"two tools": {findings: []model.Finding{tool, otherTool}, summary: Summary{OnlyInTools: 1}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tracker, server, _ := newTracker(t)
			tracker.Config.Triage.Mode = config.TriageSuggest
			run := checked(tt.findings, tt.answers...)
			if got := sync(t, tracker, run); got != tt.summary {
				t.Fatalf("summary = %+v, want %+v", got, tt.summary)
			}
			for _, issue := range server.Issues {
				requireText(t, issue.Body, tt.want...)
				if strings.Contains(issue.Body, "0.0.8") {
					t.Errorf("the version of the tool has a row:\n%s", issue.Body)
				}
			}
			if got := sync(t, tracker, run); got.Created+got.Updated != 0 {
				t.Errorf("the same run again: %+v", got)
			}
		})
	}
}

// An answer is about some versions of a package. It counts as long as the
// project has one of them, whatever else it has.
func TestAnAnswerStaysWithItsVersion(t *testing.T) {
	t.Parallel()
	tracker, server, _ := newTracker(t)
	tracker.Config.Triage.Mode = config.TriageSuggest
	used := finding("CVE-2026-1", model.SeverityHigh)
	sameFile, otherFile := used, used
	used.Component.Version = "0.9.0"
	otherFile.Component.Path = "web/package-lock.json"

	sync(t, tracker, checked([]model.Finding{used, sameFile, otherFile}, answered(used, triage.Affected, triage.Proof{File: "a.js", Line: 1})))
	requireText(t, server.Issues[0].Body, "### acme/web: affected")
	sync(t, tracker, checked([]model.Finding{used, sameFile, otherFile}))
	requireText(t, server.Issues[0].Body, "### acme/web: affected")
	sync(t, tracker, checked([]model.Finding{sameFile, otherFile}))
	if text := server.Issues[0].Body; strings.Contains(text, "### acme/web") {
		t.Errorf("the project no longer has the version of the answer:\n%s", text)
	}
}

func TestEachPlaceIsResolvedOnItsOwn(t *testing.T) {
	t.Parallel()
	tracker, server, at := newTracker(t)
	first, second := finding("CVE-2026-1", model.SeverityHigh), finding("CVE-2026-1", model.SeverityHigh)
	first.Component.Path, second.Component.Path = "a/package-lock.json", "b/package-lock.json"
	sync(t, tracker, checked([]model.Finding{first, second}))
	issue := server.Issues[0]

	at.now = at.now.AddDate(0, 0, 10)
	if got := sync(t, tracker, checked([]model.Finding{second})); got != (Summary{Updated: 1}) {
		t.Errorf("one of two files is fixed: %+v", got)
	}
	requireText(t, issue.Body, "| a/package-lock.json | `1.0.1` |  | resolved on 2026-12-11 |\n",
		"| b/package-lock.json | `1.0.1` | 2026-12-31 | open since 2026-12-01 |\n")
	if got := sync(t, tracker, checked(nil)); got != (Summary{Closed: 1}) {
		t.Errorf("both are fixed: %+v", got)
	}
}

// A person can accept a vulnerability in one package. In the others, it still
// counts.
func TestEachPackageIsAcceptedOnItsOwn(t *testing.T) {
	t.Parallel()
	tracker, server, _ := newTracker(t)
	tracker.Config.Triage.Mode = config.TriageSuggest
	ui, other := finding("CVE-2026-1", model.SeverityHigh), finding("CVE-2026-1", model.SeverityHigh)
	other.Component.Name = "@acme/server"
	unused := answered(ui, triage.NotAffected, triage.Proof{Search: "ui"})
	sync(t, tracker, checked([]model.Finding{ui, other}, unused))
	issue := server.Issues[0]
	requireText(t, issue.Body, "### acme/web: not affected", "No person has confirmed it")

	run := checked([]model.Finding{other}, unused)
	run.Repositories[0].Scan.Ignored = []scan.Ignored{{Finding: ui, Reason: "we do not call it"}}
	sync(t, tracker, run)
	requireText(t, issue.Body, "| `@acme/ui@1.0.0` | package-lock.json | `1.0.1` |  | accepted on 2026-12-01: we do not call it |\n",
		"| `@acme/server@1.0.0` | package-lock.json | `1.0.1` | 2026-12-31 | open since 2026-12-01 |\n")
	_, digest, err := tracker.Digest(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(issue.Body, "No person has confirmed it") || strings.Contains(digest, "has to confirm it") {
		t.Errorf("a person has confirmed it:\n%s\n%s", issue.Body, digest)
	}
}

// Else a project could get a new deadline by moving a file.
func TestAFileThatMovesKeepsItsDeadline(t *testing.T) {
	t.Parallel()
	tracker, server, at := newTracker(t)
	before := finding("CVE-2026-1", model.SeverityHigh)
	after := before
	after.Component.Path = "web/package-lock.json"
	sync(t, tracker, checked([]model.Finding{before}))
	issue := server.Issues[0]

	at.now = at.now.AddDate(0, 0, 10)
	if got := sync(t, tracker, checked([]model.Finding{after})); got != (Summary{Updated: 1}) {
		t.Errorf("summary = %+v", got)
	}
	requireText(t, issue.Body, "| web/package-lock.json | `1.0.1` | 2026-12-31 | open since 2026-12-01 |\n")
	if strings.Contains(issue.Body, "resolved on") {
		t.Errorf("nobody has resolved it:\n%s", issue.Body)
	}

	closed := at.now
	issue.State, issue.ClosedAt = "closed", &closed // by a person
	at.now = at.now.AddDate(0, 0, 1)
	sync(t, tracker, checked([]model.Finding{before}))
	if issue.State != "closed" {
		t.Error("moving the file opened the issue again")
	}
}

// Only a place that leaves its file in the same run has moved, and nobody has
// accepted that one.
func TestANewFileIsNoMove(t *testing.T) {
	t.Parallel()
	app := finding("CVE-2026-1", model.SeverityHigh)
	docs := app
	docs.Component.Path = "docs/package-lock.json"
	for name, run := range map[string]func(*testing.T, *Tracker, *clock) bundle.Bundle{
		"resolved earlier": func(t *testing.T, tracker *Tracker, at *clock) bundle.Bundle {
			sync(t, tracker, checked(nil))
			at.now = at.now.AddDate(0, 0, 1)
			return checked([]model.Finding{docs})
		},
		"accepted": func(*testing.T, *Tracker, *clock) bundle.Bundle {
			run := checked([]model.Finding{docs})
			run.Repositories[0].Scan.Ignored = []scan.Ignored{{Finding: app, Reason: "not used"}}
			return run
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tracker, server, at := newTracker(t)
			sync(t, tracker, checked([]model.Finding{app}))
			at.now = at.now.AddDate(0, 0, 9)
			sync(t, tracker, run(t, tracker, at))
			requireText(t, server.Issues[0].Body, "| package-lock.json |",
				"| docs/package-lock.json | `1.0.1` | "+at.day(30).Format(time.DateOnly)+" | open since "+at.now.Format(time.DateOnly)+" |\n")
		})
	}
}

// What no longer needs an issue may still have one, and it has to stay true.
func TestAnIssueFollowsWhatGetsLessUrgent(t *testing.T) {
	t.Parallel()
	line := triage.Proof{File: "a.js", Line: 1}
	for name, tt := range map[string]struct {
		change func(*model.Finding, *triage.Answer)
		title  string
		want   []string
	}{
		"a lower rating": {
			func(f *model.Finding, _ *triage.Answer) {
				f.Advisory.Severity, f.FixedVersion = model.SeverityLow, "1.0.7"
			},
			"CVE-2026-1 in @acme/ui (medium)",
			[]string{"Official rating: low.", "| `1.0.7` |  | open since 2026-12-01 |\n", "### acme/web: affected"},
		},
		"another answer": {
			func(_ *model.Finding, a *triage.Answer) { a.Verdict = triage.NotAffected },
			"CVE-2026-1 in @acme/ui (low)",
			[]string{"| `1.0.1` |  | open since 2026-12-01 |\n", "### acme/web: not affected"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tracker, server, at := newTracker(t)
			tracker.Config.Triage.Mode = config.TriageSuggest
			known := finding("CVE-2026-1", model.SeverityMedium)
			found := answered(known, triage.Affected, line)
			sync(t, tracker, checked([]model.Finding{known}, found))
			issue := server.Issues[0]
			requireText(t, issue.Title, "(high)")

			tt.change(&known, &found)
			at.now = at.now.AddDate(0, 0, 40)
			if got := sync(t, tracker, checked([]model.Finding{known}, found)); got != (Summary{Updated: 1}) || issue.State != "open" {
				t.Errorf("summary = %+v, issue %s", got, issue.State)
			}
			if issue.Title != tt.title {
				t.Errorf("title = %q, want %q", issue.Title, tt.title)
			}
			requireText(t, issue.Body, tt.want...)
			if _, digest, err := tracker.Digest(t.Context()); err != nil || strings.Contains(digest, "late") {
				t.Errorf("%v\n%s", err, digest)
			}

			sync(t, tracker, checked(nil))
			if got := sync(t, tracker, checked([]model.Finding{known}, found)); got != (Summary{}) || issue.State != "closed" {
				t.Errorf("it came back, but it needs no issue: %+v, issue %s", got, issue.State)
			}
		})
	}
}

// Many vulnerabilities get their CVE number days after they are published.
func TestAnIssueFollowsItsVulnerabilityToANewID(t *testing.T) {
	t.Parallel()
	const before, after = "GHSA-aaaa-bbbb-cccc", "CVE-2026-1"
	first := finding(before, model.SeverityHigh)
	numbered := finding(after, model.SeverityHigh)
	numbered.Advisory.Aliases = []string{before}
	accepted := checked(nil)
	accepted.Repositories[0].Scan.Ignored = []scan.Ignored{{Finding: numbered, Reason: "not used"}}
	unread := checked([]model.Finding{numbered})
	unread.Repositories[0].Scan.Problems = []string{"osv.dev did not answer"}

	for name, tt := range map[string]struct {
		run     bundle.Bundle
		summary Summary
		title   string
		want    []string
	}{
		"it is still there":    {checked([]model.Finding{numbered}), Summary{Updated: 1}, after, []string{"| 2026-12-31 | open since 2026-12-01 |", "### acme/web: affected"}},
		"a person accepted it": {accepted, Summary{Closed: 1}, after, []string{"accepted on 2026-12-21: not used"}},
		"it is fixed":          {checked(nil), Summary{Closed: 1}, before, []string{"resolved on 2026-12-21"}},
		"the scan failed":      {unread, Summary{}, before, []string{"open since 2026-12-01"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tracker, server, at := newTracker(t)
			tracker.Config.Triage.Mode = config.TriageSuggest
			sync(t, tracker, checked([]model.Finding{first}, answered(first, triage.Affected, triage.Proof{File: "a.js", Line: 1})))
			at.now = at.now.AddDate(0, 0, 20)
			if got := sync(t, tracker, tt.run); got != tt.summary || len(server.Issues) != 1 {
				t.Errorf("summary = %+v, want %+v, with %d issues", got, tt.summary, len(server.Issues))
			}
			if !strings.HasPrefix(server.Issues[0].Title, tt.title+" in @acme/ui") {
				t.Errorf("title = %q", server.Issues[0].Title)
			}
			requireText(t, server.Issues[0].Body, tt.want...)
			if got := sync(t, tracker, tt.run); got != (Summary{}) {
				t.Errorf("the same run again: %+v", got)
			}
		})
	}
}

// Earlier versions opened a second issue under the new ID. That one goes on.
func TestAnOldIssueDoesNotReplaceTheNewOne(t *testing.T) {
	t.Parallel()
	tracker, server, at := newTracker(t)
	numbered := finding("CVE-2026-1", model.SeverityHigh)
	sync(t, tracker, checked([]model.Finding{finding("GHSA-aaaa-bbbb-cccc", model.SeverityHigh)}))
	at.now = at.now.AddDate(0, 0, 20)
	sync(t, tracker, checked([]model.Finding{numbered})) // nobody says yet that both are the same

	numbered.Advisory.Aliases = []string{"GHSA-aaaa-bbbb-cccc"}
	if got := sync(t, tracker, checked([]model.Finding{numbered})); got != (Summary{}) {
		t.Errorf("summary = %+v", got)
	}
	if server.Issues[0].State != "closed" || server.Issues[1].State != "open" {
		t.Errorf("the issues are %s and %s", server.Issues[0].State, server.Issues[1].State)
	}
}

// One advisory can name several CVEs, as Go's does for two flaws of HTTP/2. The
// other CVE has an issue of its own.
func TestAnAdvisoryTakesNoIssueOfAnother(t *testing.T) {
	t.Parallel()
	const secondCVE, ghsa = "CVE-2026-101", "GHSA-aaaa-bbbb-cccc"
	for name, tt := range map[string]struct{ other, problem string }{
		"two CVEs":                            {other: secondCVE},
		"two CVEs, and one cannot be checked": {other: secondCVE, problem: "the clone failed"},
		"a report knows only the GHSA number": {other: ghsa},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tracker, server, at := newTracker(t)
			other := finding(tt.other, model.SeverityHigh)
			sync(t, tracker, results(map[string][]model.Finding{"acme/api": {other}, "acme/web": nil}))
			issue := server.Issues[0]

			at.now = at.now.AddDate(0, 0, 20)
			both := finding("CVE-2026-100", model.SeverityHigh)
			both.Component.Name, both.Advisory.Aliases = "@acme/server", []string{secondCVE, ghsa}
			run := results(map[string][]model.Finding{"acme/api": {other}, "acme/web": {both}})
			for i := range run.Repositories {
				if run.Repositories[i].Name == "acme/api" {
					run.Repositories[i].Error = tt.problem
				}
			}
			if got := sync(t, tracker, run); got != (Summary{Created: 1}) {
				t.Errorf("summary = %+v", got)
			}
			requireText(t, issue.Title, tt.other+" in @acme/ui")
			requireText(t, issue.Body, "| acme/api | `@acme/ui@1.0.0` | package-lock.json | `1.0.1` | 2026-12-31 | open since 2026-12-01 |\n")
			if strings.Contains(issue.Body, "acme/web") {
				t.Errorf("the issue has a row of another vulnerability:\n%s", issue.Body)
			}
		})
	}
}
