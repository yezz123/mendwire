package tracker

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/fix"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/githubtest"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/proposal"
	"github.com/yezz123/mendwire/internal/publish"
	"github.com/yezz123/mendwire/internal/scan"
	"github.com/yezz123/mendwire/internal/triage"
)

type clock struct{ now time.Time }

func newTracker(t *testing.T) (*Tracker, *githubtest.Server, *clock) {
	t.Helper()
	server := githubtest.New(t)
	at := &clock{time.Date(2026, 12, 1, 6, 0, 0, 0, time.UTC)}
	cfg := config.Default()
	cfg.Tracker.Repository = "acme/security"
	return &Tracker{
		GitHub: server.Client(), Config: cfg, Now: func() time.Time { return at.now }, Log: slog.New(slog.DiscardHandler),
	}, server, at
}

func finding(id string, severity model.Severity) model.Finding {
	return model.Finding{
		Component:    model.Component{Kind: model.KindPackage, Ecosystem: "npm", Name: "@acme/ui", Version: "1.0.0", Path: "package-lock.json"},
		Advisory:     model.Advisory{ID: id, Summary: "Bad --> <!-- thing", URL: "https://osv.dev/1", Severity: severity, Published: time.Date(2026, 11, 21, 6, 0, 0, 0, time.UTC)},
		FixedVersion: "1.0.1",
	}
}

func results(repositories map[string][]model.Finding) bundle.Bundle {
	var out bundle.Bundle
	for _, name := range []string{"acme/api", "acme/web"} {
		if findings, ok := repositories[name]; ok {
			out.Repositories = append(out.Repositories, bundle.Repository{Name: name, Scan: scan.Result{Findings: findings}})
		}
	}
	return out
}

func sync(t *testing.T, tracker *Tracker, run bundle.Bundle, published ...publish.Result) Summary {
	t.Helper()
	run.StartedAt = cmp.Or(run.StartedAt, tracker.Now())
	summary, err := tracker.Sync(context.Background(), run, published)
	if err != nil {
		t.Fatal(err)
	}
	return summary
}

// refresh takes over what a run found for a request.
func refresh(t *testing.T, tracker *Tracker, number int, run bundle.Bundle) {
	t.Helper()
	run.StartedAt = cmp.Or(run.StartedAt, tracker.Now())
	request, err := tracker.Request(t.Context(), number)
	if err != nil {
		t.Fatal(err)
	}
	if err := tracker.Refresh(t.Context(), request, run); err != nil {
		t.Fatal(err)
	}
}

func TestOlderResultsDoNotReplaceNewerOnes(t *testing.T) {
	t.Parallel()
	pull := publish.Result{Repository: "acme/web", Ecosystem: "npm", Package: "@acme/ui", URL: "https://github.test/pull/7"}
	vulnerable, clean := files(unsafe("unpinned-uses", "a.yml", model.SeverityHigh)), files()
	vulnerable.Repositories[0].Scan.Findings = []model.Finding{finding("CVE-2026-1", model.SeverityHigh)}
	vulnerable.Repositories[0].Fixes = []bundle.Fix{{Plan: fix.Plan{Ecosystem: "npm", Name: "@acme/ui"}}}
	for name, tt := range map[string]struct {
		older, newer bundle.Bundle
		state        string
	}{
		"solved since then": {vulnerable, clean, "closed"},
		"found since then":  {clean, vulnerable, "open"},
	} {
		tracker, server, at := newTracker(t)
		tt.older.StartedAt = at.now
		sync(t, tracker, tt.older)
		at.now = at.now.Add(2 * time.Hour)
		sync(t, tracker, tt.newer, pull)
		at.now = at.now.Add(2 * time.Hour)
		if got := sync(t, tracker, tt.older); got != (Summary{}) || len(server.Issues) != 2 {
			t.Errorf("%s: %+v, with %d issues", name, got, len(server.Issues))
		}
		tracker.Config.Repositories = []config.Repository{{Name: "acme/web"}}
		for _, issue := range server.Issues {
			refresh(t, tracker, issue.Number, tt.older) // changes only issues about a vulnerability
			if issue.State != tt.state {
				t.Errorf("%s: %s is %s", name, issue.Title, issue.State)
			}
		}
	}
}

// GitHub can repeat the job that publishes the results of a run, also after a
// newer run.
func TestLateResultsChangeNoIssue(t *testing.T) {
	t.Parallel()
	tracker, server, at := newTracker(t)
	tracker.Config.Triage.Mode = config.TriageSuggest
	tracker.Config.Repositories = []config.Repository{{Name: "acme/web"}}
	begin := at.now
	run := func(hour int, fixed string, others ...model.Finding) bundle.Bundle {
		found := finding("CVE-2026-1", model.SeverityHigh)
		found.FixedVersion = fixed
		out := files(unsafe("unpinned-uses", fixed+".yml", model.SeverityHigh))
		out.StartedAt = begin.Add(time.Duration(hour) * time.Hour)
		out.Repositories[0].Scan.Findings = slices.Concat(others, []model.Finding{found})
		return out
	}
	publishAt := func(hour int, run bundle.Bundle, want Summary, published ...publish.Result) {
		t.Helper()
		at.now = begin.Add(time.Duration(hour)*time.Hour + 30*time.Minute)
		if got := sync(t, tracker, run, published...); got != want {
			t.Errorf("published after %d hours: %+v, want %+v", hour, got, want)
		}
	}
	pull := publish.Result{Repository: "acme/web", Ecosystem: "npm", Package: "@acme/ui", URL: "https://github.test/pull/7"}
	publishAt(0, run(0, "1.0.1"), Summary{Created: 2})
	publishAt(2, run(2, "1.0.2"), Summary{Updated: 2}, pull)
	publishAt(3, run(1, "1.0.1", finding("CVE-2026-2", model.SeverityHigh)), Summary{})
	publishAt(4, run(2, "1.0.2"), Summary{}, pull) // the same run again
	requireText(t, server.Issues[0].Body, "`1.0.2`", pull.URL)

	// A person has asked, and that does not make the next results late ones.
	asked := finding("CVE-2026-1", model.SeverityHigh)
	refresh(t, tracker, 1, checked([]model.Finding{asked}, answered(asked, triage.Affected, triage.Proof{File: "a.py", Line: 1})))
	requireText(t, server.Issues[0].Body, "### acme/web: affected", "`1.0.1`")
	publishAt(5, run(3, "1.0.2"), Summary{Updated: 1}, pull)
	requireText(t, server.Issues[0].Body, "### acme/web: affected", "`1.0.2`")
	publishAt(6, run(6, "1.0.2"), Summary{}, pull) // without news
}

// A run can be about some of the projects, and can fail for others.
func TestLateResultsCountForOtherProjects(t *testing.T) {
	t.Parallel()
	tracker, server, at := newTracker(t)
	begin := at.now
	both := func(hour int, web, api string) bundle.Bundle {
		one, two := finding("CVE-2026-1", model.SeverityHigh), finding("CVE-2026-1", model.SeverityHigh)
		one.FixedVersion, two.FixedVersion = web, api
		run := results(map[string][]model.Finding{"acme/web": {one}, "acme/api": {two}})
		run.StartedAt = begin.Add(time.Duration(hour) * time.Hour)
		return run
	}
	newer := both(3, "1.0.3", "1.0.3")
	newer.Repositories[0].Scan.Problems = []string{"osv.dev did not answer"} // for acme/api
	const api, web = "| acme/api | `@acme/ui@1.0.0` | package-lock.json | `%s` |", "| acme/web | `@acme/ui@1.0.0` | package-lock.json | `%s` |"
	for _, tt := range []struct {
		run      bundle.Bundle
		api, web string
	}{
		{both(0, "1.0.0", "1.0.0"), "1.0.0", "1.0.0"},
		{newer, "1.0.0", "1.0.3"},
		{both(2, "1.0.2", "1.0.2"), "1.0.2", "1.0.3"},
		{both(2, "1.0.1", "1.0.1"), "1.0.1", "1.0.3"},
	} {
		at.now = at.now.Add(5 * time.Hour)
		sync(t, tracker, tt.run)
		requireText(t, server.Issues[0].Body, fmt.Sprintf(api, tt.api), fmt.Sprintf(web, tt.web))
	}
}

// The issue about files can be the only one that the newer run has changed.
func TestLateResultsChangeNoIssueAboutFiles(t *testing.T) {
	t.Parallel()
	tracker, server, at := newTracker(t)
	begin := at.now
	for _, tt := range []struct {
		started, published int // in hours
		file               string
		want               Summary
	}{
		{0, 1, "a.yml", Summary{Created: 1}},
		{3, 4, "b.yml", Summary{Updated: 1}},
		{2, 5, "c.yml", Summary{}},
	} {
		run := files(unsafe("unpinned-uses", tt.file, model.SeverityHigh))
		run.StartedAt, at.now = begin.Add(time.Duration(tt.started)*time.Hour), begin.Add(time.Duration(tt.published)*time.Hour)
		if got := sync(t, tracker, run); got != tt.want {
			t.Errorf("%s: %+v", tt.file, got)
		}
	}
	requireText(t, server.Issues[0].Body, "b.yml")
}

// The newer run can have changed only one of the issues about a project.
func TestLateResultsCompareWithEveryIssue(t *testing.T) {
	t.Parallel()
	tracker, server, at := newTracker(t)
	begin := at.now
	run := func(started, published int, file string, findings ...model.Finding) Summary {
		t.Helper()
		run := files(unsafe("unpinned-uses", file, model.SeverityHigh))
		run.StartedAt, run.Repositories[0].Scan.Findings = begin.Add(time.Duration(started)*time.Hour), findings
		at.now = begin.Add(time.Duration(published) * time.Hour)
		return sync(t, tracker, run)
	}
	one, two := finding("CVE-2026-1", model.SeverityHigh), finding("CVE-2026-2", model.SeverityHigh)
	run(0, 1, "a.yml", one)
	if got := run(3, 4, "b.yml", one); got != (Summary{Updated: 1}) {
		t.Fatalf("only the files are different: %+v", got)
	}
	if got := run(2, 5, "b.yml", one, two); got != (Summary{}) {
		t.Errorf("late results after a change of the files: %+v", got)
	}

	run(6, 7, "b.yml") // it is solved, and closes the issue
	server.Issues[0].ClosedAt = new(at.now)
	twin := *server.Issues[0]
	twin.Number = len(server.Issues) + 1 // a newer issue about the same
	server.Issues = append(server.Issues, &twin)
	server.Issues[0].State = "open" // by a person, so this one goes on
	run(8, 9, "b.yml", one)
	if got := run(12, 13, "b.yml"); got != (Summary{Closed: 1}) || !strings.Contains(server.Issues[0].Body, "resolved on") {
		t.Fatalf("solved again: %+v", got)
	}
	if got := run(11, 14, "b.yml", one); got != (Summary{}) {
		t.Errorf("late results after a change of the other issue: %+v", got)
	}
}

// GitHub can repeat the job that answers a request too.
func TestALateRequestChangesNoIssue(t *testing.T) {
	t.Parallel()
	tracker, server, at := newTracker(t)
	tracker.Config.Triage.Mode = config.TriageSuggest
	tracker.Config.Repositories = []config.Repository{{Name: "acme/web"}}
	found := finding("CVE-2026-1", model.SeverityHigh)
	request := checked([]model.Finding{found}, answered(found, triage.Affected, triage.Proof{File: "a.py", Line: 1}))
	request.StartedAt = at.now
	refreshed := func() bool {
		before := server.Issues[0].Body
		refresh(t, tracker, 1, request)
		return server.Issues[0].Body != before
	}
	newer := finding("CVE-2026-1", model.SeverityCritical)
	newer.FixedVersion = "1.0.2"
	at.now = at.now.Add(time.Hour)
	again := answered(newer, triage.NotAffected, triage.Proof{Search: "ui"})
	again.Asked = at.now
	if sync(t, tracker, checked([]model.Finding{newer}, again)); refreshed() {
		t.Errorf("a newer run knows better:\n%s", server.Issues[0].Body)
	}
	at.now = at.now.Add(time.Hour)
	if request.StartedAt = at.now; !refreshed() {
		t.Errorf("the request is newer:\n%s", server.Issues[0].Body)
	}
}

// The agent can take so long that a run begins and ends in the meantime. That run
// does not know the answer, and neither does its memory.
func TestALateAnswerStillCounts(t *testing.T) {
	t.Parallel()
	for _, mode := range []config.TriageMode{config.TriageWatch, config.TriageSuggest} {
		t.Run(string(mode), func(t *testing.T) {
			t.Parallel()
			tracker, server, at := newTracker(t)
			tracker.Config.Triage.Mode = mode
			tracker.Config.Repositories = []config.Repository{{Name: "acme/web"}}
			found := finding("CVE-2026-1", model.SeverityHigh)
			first := answered(found, triage.NotAffected, triage.Proof{Search: "ui"})
			sync(t, tracker, checked([]model.Finding{found}, first))

			answer := answered(found, triage.Affected, triage.Proof{File: "a.py", Line: 1})
			answer.Asked = at.now.Add(2 * time.Hour)
			request := checked([]model.Finding{found}, answer)
			request.StartedAt = answer.Asked
			at.now = at.now.Add(3 * time.Hour)
			newer := found
			newer.FixedVersion = "1.0.2"
			sync(t, tracker, checked([]model.Finding{newer}, first))
			at.now = at.now.Add(time.Hour)
			refresh(t, tracker, 1, request)
			issue := server.Issues[0]
			requireText(t, issue.Body, "`1.0.2`")
			if got := strings.Contains(issue.Body, "### acme/web: affected"); got != mode.Shows() {
				t.Errorf("the answer is there: %t\n%s", got, issue.Body)
			}

			at.now = at.now.AddDate(0, 0, 1)
			sync(t, tracker, checked([]model.Finding{newer}, first))
			requireText(t, issue.Title, "(high)") // else it does not seem to affect the project
		})
	}
}

// A request notes no run, only that the place opened or closed.
func TestARequestIsNewerThanLateResults(t *testing.T) {
	t.Parallel()
	found, solved := checked([]model.Finding{finding("CVE-2026-1", model.SeverityHigh)}), checked(nil)
	for name, tt := range map[string]struct {
		runs           []bundle.Bundle
		request, after bundle.Bundle
		late, newer    string // the state of the issue when the run after it began earlier, or later
	}{
		"solved since then": {[]bundle.Bundle{found}, solved, found, "closed", "open"},
		"found since then":  {[]bundle.Bundle{found, solved}, found, solved, "open", "closed"},
	} {
		tracker, server, at := newTracker(t)
		tracker.Config.Repositories = []config.Repository{{Name: "acme/web"}}
		for _, run := range tt.runs {
			sync(t, tracker, run)
			server.Issues[0].ClosedAt = new(at.now)
			at.now = at.now.Add(2 * time.Hour)
		}
		asked := at.now
		refresh(t, tracker, 1, tt.request)
		server.Issues[0].ClosedAt = &asked
		for _, run := range []struct {
			started time.Time
			state   string
		}{{asked.Add(-time.Hour), tt.late}, {asked.Add(time.Hour), tt.newer}} {
			at.now = at.now.Add(3 * time.Hour)
			tt.after.StartedAt = run.started
			if sync(t, tracker, tt.after); server.Issues[0].State != run.state {
				t.Errorf("%s: a run from %s, and the issue is %s", name, run.started, server.Issues[0].State)
			}
		}
	}
}

func TestAPlaceThatComesBackKnowsItsLastRun(t *testing.T) {
	t.Parallel()
	tracker, server, at := newTracker(t)
	tracker.Config.Repositories = []config.Repository{{Name: "acme/web"}}
	first := checked([]model.Finding{finding("CVE-2026-1", model.SeverityHigh)})
	first.StartedAt = at.now
	sync(t, tracker, first)
	at.now = at.now.Add(2 * time.Hour)
	sync(t, tracker, checked(nil))
	server.Issues[0].ClosedAt = new(at.now)
	at.now = at.now.Add(2 * time.Hour)
	again := finding("CVE-2026-1", model.SeverityHigh)
	again.FixedVersion = "1.0.2"
	refresh(t, tracker, 1, checked([]model.Finding{again}))
	at.now = at.now.Add(2 * time.Hour)
	if got := sync(t, tracker, first); got != (Summary{}) {
		t.Errorf("results from before the last run: %+v", got)
	}
}

// Else nothing could close these issues for years.
func TestAWrongClockIsForgotten(t *testing.T) {
	t.Parallel()
	tracker, server, at := newTracker(t)
	run := files(unsafe("unpinned-uses", "a.yml", model.SeverityHigh))
	run.Repositories[0].Scan.Findings = []model.Finding{finding("CVE-2026-1", model.SeverityHigh)}
	today := at.now
	at.now = today.AddDate(9, 0, 0)
	sync(t, tracker, run)
	at.now = today
	if got := sync(t, tracker, files()); got != (Summary{Closed: 2}) {
		t.Errorf("%+v, issues: %s, %s", got, server.Issues[0].State, server.Issues[1].State)
	}
}

func TestAnotherSpellingIsTheSameProject(t *testing.T) {
	t.Parallel()
	tracker, server, at := newTracker(t)
	tracker.Config.Triage.Mode = config.TriageSuggest
	one, two := finding("CVE-2026-1", model.SeverityHigh), finding("CVE-2026-2", model.SeverityHigh)
	run := files(unsafe("unpinned-uses", "a.yml", model.SeverityHigh))
	run.Repositories[0].Scan.Findings = []model.Finding{one, two}
	run.Repositories[0].Triage.Answers = []triage.Answer{answered(one, triage.Affected), answered(two, triage.Affected)}
	sync(t, tracker, run)

	at.now = at.now.AddDate(0, 0, 1)
	tracker.Config.Repositories = []config.Repository{{Name: "Acme/Web"}}
	run.Repositories[0].Name, run.Repositories[0].Triage.Answers = "Acme/Web", nil // the earlier ones still count
	refresh(t, tracker, 1, run)
	if got := sync(t, tracker, run); got != (Summary{Updated: 2}) || len(server.Issues) != 3 {
		t.Errorf("%+v, with %d issues", got, len(server.Issues))
	}
	for _, issue := range server.Issues {
		if text := issue.Title + issue.Body; strings.Contains(text, "acme/web") || !strings.Contains(text, "Acme/Web") {
			t.Errorf("%s:\n%s", issue.Title, issue.Body)
		}
	}
	requireText(t, server.Issues[0].Body, "It uses")
}

func TestIssueLifecycle(t *testing.T) {
	t.Parallel()
	tracker, server, at := newTracker(t)
	high := finding("CVE-2026-1", model.SeverityHigh)
	both := map[string][]model.Finding{"acme/web": {high, finding("CVE-2026-2", model.SeverityLow)}, "acme/api": {high}}

	if got := sync(t, tracker, results(both)); got != (Summary{Created: 1}) {
		t.Fatalf("first run: %+v", got)
	}
	issue := server.Issues[0]
	if issue.Title != "CVE-2026-1 in @acme/ui (high)" || strings.Count(issue.Body, "open since 2026-12-01") != 2 {
		t.Errorf("issue %q:\n%s", issue.Title, issue.Body)
	}
	issue.Body = strings.ReplaceAll(issue.Body, "\n", "\r\n") // as after an edit in a browser
	if got := sync(t, tracker, results(both)); got != (Summary{}) {
		t.Errorf("an unchanged run wrote: %+v", got)
	}

	pull := publish.Result{Repository: "acme/web", Ecosystem: "npm", Package: "@acme/ui", URL: "https://github.test/pull/7"}
	at.now = at.now.AddDate(0, 0, 1)
	if got := sync(t, tracker, results(both), pull); got.Updated != 1 || !strings.Contains(issue.Body, "[review the pull request](https://github.test/pull/7)") {
		t.Errorf("with a pull request: %+v\n%s", got, issue.Body)
	}

	// One project is fixed, the other could not be checked and keeps its state.
	partly := results(map[string][]model.Finding{"acme/web": nil})
	partly.Repositories = append(partly.Repositories, bundle.Repository{Name: "acme/api", Error: "clone failed"})
	if got := sync(t, tracker, partly); got.Closed != 0 || issue.State != "open" || !strings.Contains(issue.Body, "resolved on 2026-12-02") {
		t.Errorf("partly fixed: %+v\n%s", got, issue.Body)
	}
	fixed := results(map[string][]model.Finding{"acme/web": nil, "acme/api": nil})
	if got := sync(t, tracker, fixed); got.Closed != 1 || issue.State != "closed" {
		t.Errorf("all fixed: %+v", got)
	}
	issue.State = "open" // by a person, although nothing is affected
	if got := sync(t, tracker, fixed); got.Closed != 1 || issue.State != "closed" {
		t.Errorf("opened for no reason: %+v", got)
	}

	at.now = time.Now().UTC().Add(time.Hour) // after the fake server closed the issue
	if got := sync(t, tracker, results(both)); got.Updated != 1 || issue.State != "open" || len(server.Issues) != 1 {
		t.Errorf("came back: %+v, state %s", got, issue.State)
	}
}

func TestRowsFollowTheirComponents(t *testing.T) {
	t.Parallel()
	tracker, server, at := newTracker(t)
	app := finding("CVE-2026-1", model.SeverityHigh)
	app.Advisory.Exploited = &model.Exploited{Added: "2026-11-30"}
	docs := app
	docs.Component.Path = "docs/package-lock.json"
	sync(t, tracker, checked([]model.Finding{app, docs}))
	issue := server.Issues[0]
	requireText(t, issue.Body, "**Urgent:** attackers use it.",
		"| `@acme/ui@1.0.0` | package-lock.json | `1.0.1` | 2026-12-04 | open since 2026-12-01 |\n",
		"| `@acme/ui@1.0.0` | docs/package-lock.json | `1.0.1` | 2026-12-04 | open since 2026-12-01 |\n")

	// A new version is still affected, and CISA has taken the vulnerability off
	// its list.
	at.now = at.now.AddDate(0, 0, 1)
	app.Component.Version, app.Advisory.Exploited = "1.0.0-patch.1", nil
	docs.Advisory.Exploited = nil
	sync(t, tracker, checked([]model.Finding{app, docs}))
	requireText(t, issue.Body, "| `@acme/ui@1.0.0-patch.1` | package-lock.json | `1.0.1` | 2026-12-31 | open since 2026-12-01 |\n")
	if strings.Count(issue.Body, "open since") != 2 || strings.Contains(issue.Body, "Urgent") {
		t.Errorf("issue:\n%s", issue.Body)
	}
}

// Without CISA's list, a run does not know that attackers use a vulnerability.
// Its issue must not become less urgent then, and no deadline may move.
func TestADayWithoutTheListOfAttacksChangesNothing(t *testing.T) {
	t.Parallel()
	tracker, server, at := newTracker(t)
	low, other := finding("CVE-2026-1", model.SeverityLow), finding("CVE-2026-2", model.SeverityHigh)
	low.Advisory.Exploited = &model.Exploited{Added: "2026-11-30"}
	sync(t, tracker, results(map[string][]model.Finding{"acme/web": {low, other}}))
	before := server.Issues[0].Body
	requireText(t, before, "**Urgent:** attackers use it. CISA listed it on 2026-11-30.", "**Priority: critical**", "2026-12-04")

	low.Advisory.Exploited = nil
	for i, want := range []Summary{{}, {Updated: 1}} { // on the second day, CISA has taken it off the list
		at.now = at.now.AddDate(0, 0, 1)
		run := results(map[string][]model.Finding{"acme/web": {low, other}})
		if i == 0 {
			run.Repositories[0].Scan.Undecided = []string{"cisa-kev: 503 Service Unavailable"}
		}
		if got := sync(t, tracker, run); got != want || (server.Issues[0].Body == before) != (i == 0) || strings.Contains(server.Issues[1].Body, "Urgent") {
			t.Errorf("day %d: %+v\n%s", i, got, server.Issues[0].Body)
		}
		if run.Repositories[0].Scan.Findings[0].Advisory.Exploited != nil {
			t.Error("the results of the run are different now")
		}
	}
}

func TestAResolvedPlaceNoLongerCounts(t *testing.T) {
	t.Parallel()
	tracker, server, at := newTracker(t)
	tracker.Config.Triage.Mode = config.TriageSuggest
	app := finding("CVE-2026-1", model.SeverityHigh)
	app.Advisory.Exploited = &model.Exploited{Added: "2026-11-30"}
	tool := app
	tool.Component.Scope = model.ScopeDevelopment // less urgent
	run := results(map[string][]model.Finding{"acme/api": {app}, "acme/web": {tool}})
	run.Repositories[0].Triage.Answers = []triage.Answer{answered(app, triage.Affected, triage.Proof{File: "a.py", Line: 1})}
	sync(t, tracker, run)
	issue := server.Issues[0]
	requireText(t, issue.Title, "(critical)")
	requireText(t, issue.Body, "### acme/api: affected")

	at.now = at.now.AddDate(0, 0, 1)
	sync(t, tracker, results(map[string][]model.Finding{"acme/api": nil, "acme/web": {tool}}))
	requireText(t, issue.Title, "(high)")
	requireText(t, issue.Body, "| `1.0.1` |  | resolved on 2026-12-02 |\n", "| `1.0.1` | 2026-12-04 | open since 2026-12-01 |\n")
	if strings.Contains(issue.Body, "### acme/api") {
		t.Errorf("the answer about a resolved place is still there:\n%s", issue.Body)
	}
}

func TestIssuesLinkWhatWasPublished(t *testing.T) {
	t.Parallel()
	const since = "open since 2026-12-01"
	for name, tt := range map[string]struct {
		change func(*publish.Result)
		want   string
	}{
		"an update":                              {func(*publish.Result) {}, "[review the pull request](https://github.test/pull/7)"},
		"nothing":                                {func(r *publish.Result) { r.URL = "" }, since},
		"another repository":                     {func(r *publish.Result) { r.Repository = "acme/api" }, since},
		"another ecosystem":                      {func(r *publish.Result) { r.Ecosystem = "PyPI" }, since},
		"another package":                        {func(r *publish.Result) { r.Package = "@acme/web" }, since},
		"a workaround":                           {func(r *publish.Result) { r.Workaround = "CVE-2026-1" }, since + ", [temporary workaround](https://github.test/pull/7)"},
		"a workaround for another vulnerability": {func(r *publish.Result) { r.Workaround = "CVE-2026-2" }, since},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tracker, server, _ := newTracker(t)
			made := publish.Result{Repository: "acme/web", Ecosystem: "npm", Package: "@acme/ui", URL: "https://github.test/pull/7"}
			tt.change(&made)
			sync(t, tracker, checked([]model.Finding{finding("CVE-2026-1", model.SeverityHigh)}), made)
			requireText(t, server.Issues[0].Body, " | "+tt.want+" |\n")
		})
	}
}

func TestAnIssueLinksNoUpdateThatDoesNotHelp(t *testing.T) {
	t.Parallel()
	tracker, server, _ := newTracker(t)
	found := finding("CVE-2026-1", model.SeverityHigh)
	found.FixedVersion = "0.9.0" // only an older version has a fix, and the update is for something else
	made := publish.Result{Repository: "acme/web", Ecosystem: "npm", Package: "@acme/ui", URL: "https://github.test/pull/7"}
	sync(t, tracker, checked([]model.Finding{found}), made)
	requireText(t, server.Issues[0].Body, " | open since 2026-12-01 |\n")
}

func TestIssuesForgetClosedPullRequests(t *testing.T) {
	t.Parallel()
	const (
		since      = "open since 2026-12-01"
		update     = "[review the pull request](https://github.test/pull/7), which failed the project's own checks"
		workaround = ", [temporary workaround](https://github.test/pull/8)"
	)
	for name, tt := range map[string]struct {
		later   func(update, workaround *publish.Result)
		want    string
		reviews string
	}{
		"both are open":        {func(_, _ *publish.Result) {}, update + workaround, "1"},
		"a closed update":      {func(u, _ *publish.Result) { u.Closed, u.ChecksFail = true, false }, since + workaround, "0"},
		"one for an older fix": {func(u, _ *publish.Result) { u.URL, u.Closed, u.ChecksFail = "", true, false }, since + workaround, "0"},
		"a closed workaround":  {func(_, w *publish.Result) { w.Closed = true }, update, "1"},
		"no news":              {func(u, w *publish.Result) { u.URL, w.URL = "", "" }, update + workaround, "1"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tracker, server, _ := newTracker(t)
			run := checked([]model.Finding{finding("CVE-2026-1", model.SeverityHigh)})
			run.Repositories[0].Fixes = []bundle.Fix{{Plan: fix.Plan{Ecosystem: "npm", Name: "@acme/ui"}}}
			first := publish.Result{Repository: "acme/web", Ecosystem: "npm", Package: "@acme/ui", URL: "https://github.test/pull/7", ChecksFail: true}
			second := first
			second.URL, second.Workaround = "https://github.test/pull/8", "CVE-2026-1"
			sync(t, tracker, run, first, second)
			tt.later(&first, &second)
			sync(t, tracker, run, first, second)
			requireText(t, server.Issues[0].Body, " | "+tt.want+" |\n")
			_, digest, err := tracker.Digest(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			requireText(t, digest, "| Waiting for a review | "+tt.reviews+" |\n")
		})
	}
}

// A run does not look for the pull request when the vulnerability is not urgent any
// more, or in report mode. A person may have closed it by then.
func TestIssuesForgetAPullRequestThatNobodyLooksAfter(t *testing.T) {
	t.Parallel()
	tracker, server, _ := newTracker(t)
	run := checked([]model.Finding{finding("CVE-2026-1", model.SeverityHigh)})
	run.Repositories[0].Fixes = []bundle.Fix{{Plan: fix.Plan{Ecosystem: "npm", Name: "@acme/ui"}}}
	sync(t, tracker, run, publish.Result{Repository: "acme/web", Ecosystem: "npm", Package: "@acme/ui", URL: "https://github.test/pull/7"})
	const review = " | [review the pull request](https://github.test/pull/7) |\n"
	sync(t, tracker, run) // which could not publish anything
	requireText(t, server.Issues[0].Body, review)

	run.Repositories[0].Fixes, run.Repositories[0].Error = nil, "no route to host"
	sync(t, tracker, run)
	requireText(t, server.Issues[0].Body, review)
	run.Repositories[0].Error = ""
	run.Repositories[0].Fixes = []bundle.Fix{{Plan: fix.Plan{Ecosystem: "npm", Name: "@acme/ui", Workaround: true}}}
	sync(t, tracker, run)
	requireText(t, server.Issues[0].Body, " | open since 2026-12-01 |\n")
	_, digest, err := tracker.Digest(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	requireText(t, digest, "| Waiting for a review | 0 |\n")
}

// An update can be there for another vulnerability in the same package. It does
// not resolve this one.
func TestWithoutAFixThereIsNothingToReview(t *testing.T) {
	t.Parallel()
	tracker, server, _ := newTracker(t)
	found := finding("CVE-2026-1", model.SeverityHigh)
	pull := publish.Result{Repository: "acme/web", Ecosystem: "npm", Package: "@acme/ui", URL: "https://github.test/pull/7"}
	sync(t, tracker, checked([]model.Finding{found}), pull)
	requireText(t, server.Issues[0].Body, " | [review the pull request](https://github.test/pull/7) |\n")
	found.FixedVersion = "" // the fix was not one
	sync(t, tracker, checked([]model.Finding{found}), pull)
	requireText(t, server.Issues[0].Body, " | waiting for a fix |\n")
}

func TestAnIssueDoesNotLeadToAnUpdateThatDoesNotFixIt(t *testing.T) {
	t.Parallel()
	tracker, server, _ := newTracker(t)
	run := checked([]model.Finding{finding("CVE-2026-1", model.SeverityHigh), finding("CVE-2026-2", model.SeverityHigh)})
	pull := publish.Result{Repository: "acme/web", Ecosystem: "npm", Package: "@acme/ui", URL: "https://github.test/pull/7"}
	const review, open = "| [review the pull request](https://github.test/pull/7) |\n", "| open since 2026-12-01 |\n"
	path := run.Repositories[0].Scan.Findings[0].Component.Path
	for _, tt := range []struct {
		gone          string // the version that the update replaces
		left          []string
		first, second string
	}{
		{"1.0.0", nil, review, review},
		{"1.0.0", []string{"CVE-2026-2"}, review, open},
		{"1.0.0", nil, review, review},
		{"0.9.0", nil, open, open}, // somebody has moved the project on since then
	} {
		pull.Open = &proposal.Record{Files: map[string]fix.Effect{path: {Installed: []string{"9.0.0"}, Gone: []string{tt.gone}, Left: tt.left}}}
		sync(t, tracker, run, pull)
		requireText(t, server.Issues[0].Body, tt.first)
		requireText(t, server.Issues[1].Body, tt.second)
	}
}

// The pull request for the same package leaves such a file as it is, so the row
// stays after somebody has merged it.
func TestAPersonHasToChangeAProtectedFile(t *testing.T) {
	t.Parallel()
	tracker, server, _ := newTracker(t)
	lock, action := finding("CVE-2026-1", model.SeverityHigh), finding("CVE-2026-1", model.SeverityHigh)
	action.Component.Path = ".github/actions/build/package-lock.json"
	pull := publish.Result{Repository: "acme/web", Ecosystem: "npm", Package: "@acme/ui", URL: "https://github.test/pull/7"}
	const byHand = "| .github/actions/build/package-lock.json | `1.0.1` | 2026-12-31 | a person has to change this file |\n"

	sync(t, tracker, checked([]model.Finding{lock, action}), pull)
	requireText(t, server.Issues[0].Body, "| [review the pull request](https://github.test/pull/7) |\n", byHand)
	sync(t, tracker, checked([]model.Finding{action}), pull)
	requireText(t, server.Issues[0].Body, "| resolved on 2026-12-01 |\n", byHand)
	_, digest, err := tracker.Digest(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	requireText(t, digest, "| Waiting for a review | 0 |\n")
}

// Closed issues stay on GitHub, so after some years there are thousands.
func TestATitleFits(t *testing.T) {
	t.Parallel()
	tracker, server, _ := newTracker(t)
	long := finding("CVE-2026-1", model.SeverityHigh)
	long.Component.Name = strings.Repeat("x", 300)
	for _, want := range []Summary{{Created: 1}, {}} {
		if got := sync(t, tracker, results(map[string][]model.Finding{"acme/web": {long}})); got != want {
			t.Errorf("summary = %+v, want %+v", got, want)
		}
	}
	if len(server.Issues) != 1 || !strings.HasSuffix(server.Issues[0].Title, "x…") {
		t.Errorf("issues = %+v", server.Issues)
	}
}

func TestALongHistoryDoesNotStopTheTracker(t *testing.T) {
	t.Parallel()
	tracker, server, _ := newTracker(t)
	run := checked([]model.Finding{finding("CVE-2026-1", model.SeverityHigh), finding("CVE-2026-2", model.SeverityHigh)})
	sync(t, tracker, run)
	for number := 3; number <= 3_000; number++ {
		body, err := render(record{ID: fmt.Sprintf("CVE-2020-%d", number), Severity: model.SeverityHigh})
		if err != nil {
			t.Fatal(err)
		}
		server.Issues = append(server.Issues, &githubtest.Issue{Number: number, State: "closed", Body: body, Names: []string{IssueLabel}})
	}
	if err := tracker.GitHub.UpdateIssue(t.Context(), "acme/security", 1, github.IssueChange{State: "closed"}); err != nil {
		t.Fatal(err)
	}
	if got := sync(t, tracker, run); got != (Summary{}) || server.Issues[0].State != "closed" || server.Issues[1].State != "open" {
		t.Errorf("summary = %+v, issues: %+v, %+v", got, server.Issues[0].Issue, server.Issues[1].Issue)
	}
}

func TestTheSummaryCountsOnlyWhatWorked(t *testing.T) {
	t.Parallel()
	tracker, server, _ := newTracker(t)
	tracker.Config.Tracker.NewIssues = 1
	all := checked([]model.Finding{finding("CVE-2026-1", model.SeverityHigh), finding("CVE-2026-2", model.SeverityHigh)})
	try := func(run bundle.Bundle, refused string, want Summary) {
		t.Helper()
		server.Refuse = func(r *http.Request) bool { return r.Method+" "+r.URL.Path == refused }
		run.StartedAt = tracker.Now()
		got, err := tracker.Sync(t.Context(), run, nil)
		if got != want || (err != nil) != (refused != "") {
			t.Errorf("%q is refused: %+v, want %+v, %v", refused, got, want, err)
		}
	}
	const issues = "/repos/acme/security/issues"
	try(all, "POST "+issues, Summary{Waiting: 1}) // a refused one counts, so that a run does not ask for all of them
	try(all, "", Summary{Created: 1, Waiting: 1})
	changed := checked(slices.Clone(all.Repositories[0].Scan.Findings))
	changed.Repositories[0].Scan.Findings[0].FixedVersion = "1.0.2"
	changed.Repositories[0].Scan.Findings = changed.Repositories[0].Scan.Findings[:1]
	try(changed, "PATCH "+issues+"/1", Summary{})
	try(changed, "", Summary{Updated: 1})
	try(checked(nil), "PATCH "+issues+"/1", Summary{})
	try(checked(nil), "", Summary{Closed: 1})
}

// The issues about files are another list, which GitHub can refuse on its own.
func TestVulnerabilitiesDoNotWaitForTheIssuesAboutFiles(t *testing.T) {
	t.Parallel()
	tracker, server, _ := newTracker(t)
	server.Refuse = func(r *http.Request) bool {
		return r.Method == http.MethodGet && r.URL.Query().Get("labels") == weaknessLabel
	}
	run := files(unsafe("unpinned-uses", "a.yml", model.SeverityHigh))
	run.Repositories[0].Scan.Findings = []model.Finding{finding("CVE-2026-1", model.SeverityHigh)}
	got, err := tracker.Sync(t.Context(), run, nil)
	if err == nil || got != (Summary{Created: 1}) {
		t.Errorf("summary = %+v, error = %v", got, err)
	}
}

// Else one source that does not answer would close every issue.
func TestAnIncompleteScanChangesNothing(t *testing.T) {
	t.Parallel()
	tracker, server, _ := newTracker(t)
	sync(t, tracker, results(map[string][]model.Finding{"acme/web": {finding("CVE-2026-1", model.SeverityHigh)}}))
	before := server.Issues[0].Body
	run := results(map[string][]model.Finding{"acme/web": nil})
	run.Repositories[0].Scan.Problems = []string{"osv.dev did not answer"}
	if got := sync(t, tracker, run); got != (Summary{}) || server.Issues[0].State != "open" || server.Issues[0].Body != before {
		t.Errorf("summary = %+v, issue %s:\n%s", got, server.Issues[0].State, server.Issues[0].Body)
	}
}

func TestOneFailingIssueDoesNotStopTheOthers(t *testing.T) {
	t.Parallel()
	tracker, server, _ := newTracker(t)
	run := results(map[string][]model.Finding{"acme/web": {finding("CVE-2026-1", model.SeverityHigh), finding("CVE-2026-2", model.SeverityHigh)}})
	run.StartedAt = tracker.Now()
	sync(t, tracker, run)
	pull := publish.Result{Repository: "acme/web", Ecosystem: "npm", Package: "@acme/ui", URL: "https://github.test/pull/7"}
	server.Refuse = func(r *http.Request) bool {
		return r.Method == http.MethodPatch && strings.HasSuffix(r.URL.Path, "/issues/1")
	}
	_, err := tracker.Sync(t.Context(), run, []publish.Result{pull})
	if err == nil || !strings.HasPrefix(err.Error(), "CVE-2026-1: ") || strings.Contains(err.Error(), "CVE-2026-2") {
		t.Errorf("error = %v", err)
	}
	if strings.Contains(server.Issues[0].Body, pull.URL) || !strings.Contains(server.Issues[1].Body, pull.URL) {
		t.Errorf("issues:\n%s\n%s", server.Issues[0].Body, server.Issues[1].Body)
	}
}

func TestAnIssueClosedByAPersonStaysClosed(t *testing.T) {
	t.Parallel()
	tracker, server, _ := newTracker(t)
	run := results(map[string][]model.Finding{"acme/web": {finding("CVE-2026-1", model.SeverityHigh)}})
	sync(t, tracker, run)
	closed := time.Now().UTC()
	server.Issues[0].State, server.Issues[0].ClosedAt = "closed", &closed
	sync(t, tracker, run)
	if server.Issues[0].State != "closed" {
		t.Error("the issue was opened again")
	}
}

// Two runs at the same time can open an issue twice. When a person closes one of
// them, the other one goes on.
func TestOneOfTwoIssuesGoesOn(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		older, newer string
		goesOn       int
	}{{"open", "closed", 0}, {"closed", "open", 1}, {"open", "open", 1}, {"closed", "closed", 1}} {
		tracker, server, at := newTracker(t)
		high := finding("CVE-2026-1", model.SeverityHigh)
		sync(t, tracker, checked([]model.Finding{high}))
		twin := *server.Issues[0]
		twin.Number = 2
		server.Issues = append(server.Issues, &twin)
		for i, state := range []string{tt.older, tt.newer} {
			server.Issues[i].State, server.Issues[i].ClosedAt = state, &at.now
		}
		high.FixedVersion = "1.0.2"
		got := sync(t, tracker, checked([]model.Finding{high}))
		if got != (Summary{Updated: 1}) || !strings.Contains(server.Issues[tt.goesOn].Body, "`1.0.2`") {
			t.Errorf("one is %s and the newer one %s: %+v", tt.older, tt.newer, got)
		}
	}
}

func TestNewIssuesAreLimitedAndUrgentOnesComeFirst(t *testing.T) {
	t.Parallel()
	tracker, server, _ := newTracker(t)
	tracker.Config.Tracker.NewIssues = 1
	run := results(map[string][]model.Finding{"acme/web": {finding("CVE-2026-1", model.SeverityHigh), finding("CVE-2026-2", model.SeverityCritical)}})
	if got := sync(t, tracker, run); got != (Summary{Created: 1, Waiting: 1}) || !strings.HasPrefix(server.Issues[0].Title, "CVE-2026-2") {
		t.Errorf("summary = %+v, first issue %q", got, server.Issues[0].Title)
	}
}

func TestPublicTrackerIsRefused(t *testing.T) {
	t.Parallel()
	tracker, server, _ := newTracker(t)
	server.Private = false
	run := results(map[string][]model.Finding{"acme/web": {finding("CVE-2026-1", model.SeverityHigh)}})
	if _, err := tracker.Sync(context.Background(), run, nil); err == nil || server.Writes != 0 {
		t.Errorf("err = %v after %d writes", err, server.Writes)
	}
	tracker.Config.Tracker.AllowPublic = true
	if _, err := tracker.Sync(context.Background(), run, nil); err != nil {
		t.Error(err)
	}
}

func TestDigest(t *testing.T) {
	t.Parallel()
	tracker, server, at := newTracker(t)
	urgent := finding("CVE-2026-3", model.SeverityMedium)
	urgent.Advisory.Briefing = "https://zw.test/3"
	sync(t, tracker, results(map[string][]model.Finding{"acme/web": {finding("CVE-2026-1", model.SeverityHigh), finding("CVE-2026-2", model.SeverityHigh), urgent}}))
	at.now = at.now.AddDate(0, 0, 2)
	sync(t, tracker, results(map[string][]model.Finding{"acme/web": {finding("CVE-2026-2", model.SeverityHigh), urgent}}))

	title, text, err := tracker.Digest(context.Background())
	if err != nil || title != "Mendwire week 2026-W49" {
		t.Fatalf("title = %q, %v", title, err)
	}
	for _, want := range []string{"| Open vulnerabilities | 2 |", "| Resolved in a project this week | 1 |", "last 30 days | 12 days |", "| 12 days ago | acme/web |"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
	if strings.Index(text, "CVE-2026-3") > strings.Index(text, "CVE-2026-2") {
		t.Error("the urgent one is not first")
	}

	// When GitHub fails, somebody starts the job again. It must not post twice,
	// and closes what the first try has left open.
	post := func(title string) string {
		t.Helper()
		server.Refuse = func(r *http.Request) bool { return r.Method == http.MethodPatch }
		first, _ := tracker.Post(context.Background(), title, text)
		server.Refuse = nil
		url, err := tracker.Post(context.Background(), title, text)
		if err != nil || url != first {
			t.Fatalf("url = %q after %q, %v", url, first, err)
		}
		return url
	}
	last, now := post(title), post("Mendwire week 2026-W50")
	if n := len(server.Issues); n != 5 || server.Issues[3].URL != last || server.Issues[3].State != "closed" || server.Issues[4].URL != now || server.Issues[4].State != "open" {
		t.Errorf("%d issues, digests %s and %s", n, server.Issues[3].State, server.Issues[4].State)
	}

	server.Refuse = func(r *http.Request) bool {
		return strings.HasSuffix(r.URL.Path, "/issues") && r.Method == http.MethodPost
	}
	if url, err := tracker.Post(context.Background(), "Mendwire week 2026-W51", text); err == nil || url != "" || server.Issues[4].State != "open" {
		t.Errorf("without a new digest, the last one is %s; url = %q, %v", server.Issues[4].State, url, err)
	}
	changes := 0
	server.Refuse = func(r *http.Request) bool {
		if r.Method == http.MethodPatch {
			changes++
		}
		return false
	}
	if _, err := tracker.Post(context.Background(), "Mendwire week 2026-W51", text); err != nil || changes != 1 {
		t.Errorf("%d issues changed to close the last digest, %v", changes, err)
	}
}

// A person who closes an issue may not know what attackers do later.
func TestAttackersOpenAClosedIssueOnce(t *testing.T) {
	t.Parallel()
	for name, attack := range map[string]func(*model.Advisory){
		"CISA":      func(a *model.Advisory) { a.Exploited = &model.Exploited{Added: "2026-12-05"} },
		"Zero Wire": func(a *model.Advisory) { a.Briefing = "https://zw.test/1" },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tracker, server, at := newTracker(t)
			found := finding("CVE-2026-1", model.SeverityHigh)
			sync(t, tracker, checked([]model.Finding{found}))
			issue := server.Issues[0]
			closeIt := func() {
				issue.State, issue.ClosedAt = "closed", new(at.now.Add(time.Hour)) // by a person
				at.now = at.now.AddDate(0, 0, 1)
			}

			closeIt()
			if got := sync(t, tracker, checked([]model.Finding{found})); got != (Summary{}) || issue.State != "closed" {
				t.Errorf("nothing new: %+v, issue %s", got, issue.State)
			}
			attack(&found.Advisory)
			if got := sync(t, tracker, checked([]model.Finding{found})); got != (Summary{Updated: 1}) || issue.State != "open" {
				t.Errorf("attackers use it: %+v, issue %s", got, issue.State)
			}
			closeIt()
			if got := sync(t, tracker, checked([]model.Finding{found})); got != (Summary{}) || issue.State != "closed" {
				t.Errorf("closed again: %+v, issue %s", got, issue.State)
			}
		})
	}
}

// A new version of Mendwire can word its texts differently. Nobody reads that in
// hundreds of closed issues, and GitHub limits how fast an app may write.
func TestNewWordingLeavesClosedIssuesAlone(t *testing.T) {
	t.Parallel()
	tracker, server, at := newTracker(t)
	fixed, declined, open := finding("CVE-2026-1", model.SeverityHigh), finding("CVE-2026-2", model.SeverityHigh), finding("CVE-2026-3", model.SeverityHigh)
	publish := func(file string, findings ...model.Finding) Summary {
		t.Helper()
		at.now = at.now.Add(2 * time.Hour)
		run := files(unsafe("unpinned-uses", file, model.SeverityHigh))
		run.Repositories[0].Scan.Findings = findings
		return sync(t, tracker, run)
	}
	publish("a.yml", fixed, declined, open)
	aboutFiles := slices.IndexFunc(server.Issues, func(issue *githubtest.Issue) bool { return strings.HasPrefix(issue.Title, "Unsafe workflows") })
	for _, index := range []int{1, aboutFiles} {
		server.Issues[index].State, server.Issues[index].ClosedAt = "closed", new(at.now.Add(time.Hour)) // by a person
	}
	publish("a.yml", declined, open)
	for _, issue := range server.Issues {
		issue.Body = strings.ReplaceAll(issue.Body, "Mendwire updates this issue", "The robot updates this issue")
	}

	before := server.Writes
	if got := publish("a.yml", declined, open); got != (Summary{Updated: 1}) || !strings.Contains(server.Issues[2].Body, "Mendwire updates") {
		t.Errorf("only the wording changed: %+v", got)
	}
	if writes := server.Writes - before; writes != 4 { // three labels and the open issue
		t.Errorf("%d writes", writes)
	}
	declined.FixedVersion = "1.0.2"
	if got := publish("a.yml", declined, open); got != (Summary{Updated: 1}) || server.Issues[1].State != "closed" {
		t.Errorf("a closed issue has news: %+v, state %s", got, server.Issues[1].State)
	}
	requireText(t, server.Issues[1].Body, "Mendwire updates this issue", "`1.0.2`")
}

func TestWindowsLineEndsAreNoChange(t *testing.T) {
	t.Parallel()
	tracker, _, _ := newTracker(t)
	run := checked([]model.Finding{finding("CVE-2026-1", model.SeverityHigh)})
	workaround := publish.Result{Repository: "acme/web", Ecosystem: "npm", Package: "@acme/ui", Workaround: "CVE-2026-1", Change: "-a\r\n+b\r\n"}
	sync(t, tracker, run, workaround)
	if got := sync(t, tracker, run, workaround); got != (Summary{}) {
		t.Errorf("an unchanged run wrote: %+v", got)
	}
}
