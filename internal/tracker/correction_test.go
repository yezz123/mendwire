package tracker

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/githubtest"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/triage"
)

// wrong starts a tracker with an issue in which the agent says that acme/web is not
// affected. Kim may change the repository with the issues.
func wrong(t *testing.T) (*Tracker, *githubtest.Server, *clock, model.Finding) {
	t.Helper()
	tracker, server, at := newTracker(t)
	tracker.Config.Triage.Mode = config.TriageLead
	tracker.Config.Repositories = []config.Repository{{Name: "acme/web"}, {Name: "acme/api"}}
	server.Writers = []string{"kim"}
	high := finding("CVE-2026-1", model.SeverityHigh)
	sync(t, tracker, checked([]model.Finding{high}, answered(high, triage.NotAffected, triage.Proof{Search: "ui"})))
	requireText(t, server.Issues[0].Title, "(low)")
	at.now = at.now.Add(24 * time.Hour)
	return tracker, server, at, high
}

// says adds a comment of a person to the first issue.
func says(server *githubtest.Server, login string, at time.Time, text string) {
	target := server.Issues[0]
	target.Comments = append(target.Comments, github.Comment{
		ID: int64(1000 + len(target.Comments)), Body: text, User: github.User{Login: login, Type: "User"}, CreatedAt: at, UpdatedAt: at,
		Association: "MEMBER", URL: "https://github.test/c",
	})
}

func corrections(t *testing.T, tracker *Tracker) []Correction {
	t.Helper()
	all, err := tracker.Corrections(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return all
}

func counting(all []Correction) []triage.Correction { return Counting(all, nil).Known }

func TestAPersonCorrectsAnAnswer(t *testing.T) {
	t.Parallel()
	tracker, server, at, high := wrong(t)
	issue := server.Issues[0]
	requireText(t, issue.Body, "Begin the comment with `/correct affected`")
	says(server, "kim", at.now, "/correct affected\r\n\r\nThe upload page\r\ngives it every archive. <!-- and more --> The key is ghp_abcdefghijklmnopqrstuvwxyz.")

	want := triage.Correction{
		Vulnerability: "CVE-2026-1", Repository: "acme/web", Packages: []string{"@acme/ui"}, Verdict: triage.Affected,
		Reason: "The upload page gives it every archive. The key is ghp_…", Said: triage.NotAffected, Because: "It uses `ui` \"here\" | <b>@everyone</b>.",
		By: "kim", Link: "https://github.test/issues/1#issuecomment-1000", Written: at.now,
	}
	got := counting(corrections(t, tracker))
	if len(got) != 1 || strings.Contains(got[0].Reason, "ghp_a") || !strings.HasPrefix(got[0].Reason, "The upload page gives it every archive. The key is ") {
		t.Fatalf("corrections = %+v", got)
	}
	want.Reason = got[0].Reason
	if !slices.Equal(got[0].Packages, want.Packages) || got[0].By != want.By || got[0].Link != want.Link || got[0].Said != want.Said || got[0].Because != want.Because ||
		got[0].Verdict != want.Verdict || got[0].Repository != want.Repository || !got[0].Written.Equal(want.Written) || got[0].Vulnerability != want.Vulnerability {
		t.Errorf("correction = %+v", got[0])
	}

	// The run did not know it, or somebody has changed its results.
	run := checked([]model.Finding{high}, answered(high, triage.NotAffected, triage.Proof{Search: "ui"}))
	sync(t, tracker, run)
	requireText(t, issue.Title, "(high)")
	requireText(t, issue.Body, "acme/web is **affected**, says `kim` in [a comment](", "The upload page", "this answer does not lower the priority")
	for _, unwanted := range []string{"No person has confirmed it", "and more", "ghp_a"} {
		if strings.Contains(issue.Body, unwanted) {
			t.Errorf("the issue contains %q:\n%s", unwanted, issue.Body)
		}
	}
	if got := sync(t, tracker, run); got != (Summary{}) {
		t.Errorf("an unchanged run wrote: %+v", got)
	}

	// The agent answers again, and what it had said before stays known.
	better := answered(high, triage.Affected, triage.Proof{File: "a.py", Line: 1})
	better.Asked = at.now
	sync(t, tracker, checked([]model.Finding{high}, better))
	if got := counting(corrections(t, tracker)); len(got) != 1 || got[0].Said != triage.NotAffected || got[0].Because == "" {
		t.Errorf("after the next answer: %+v", got)
	}

	// Whoever deletes the comment takes it back.
	issue.Comments = nil
	sync(t, tracker, checked([]model.Finding{high}, better))
	if got := corrections(t, tracker); len(got) != 0 || strings.Contains(issue.Body, "What people corrected") {
		t.Errorf("after the comment is gone: %+v\n%s", got, issue.Body)
	}
}

// Anybody can write under an issue of a public repository, and call themselves a member.
func TestAStrangerCannotCorrectAnAnswer(t *testing.T) {
	t.Parallel()
	tracker, server, at, high := wrong(t)
	issue := server.Issues[0]
	says(server, "mallory", at.now, "/correct affected\nBecause I say so.")
	issue.Comments = append(issue.Comments, github.Comment{ // an app is no person, whatever it may do
		ID: 7, Body: "/correct affected\nBecause I say so.", User: github.User{Login: "kim", Type: "Bot"}, CreatedAt: at.now, Association: "MEMBER",
	})
	// Nor does a copy of what Mendwire writes into its own issues count.
	issue.Body = strings.Replace(issue.Body, `"projects"`, `"corrected":[{"comment":1000,"answer":"affected"}],"projects"`, 1)

	all := corrections(t, tracker)
	if len(all) != 1 || all[0].Problem == "" || len(counting(all)) != 0 {
		t.Fatalf("corrections = %+v", all)
	}
	sync(t, tracker, checked([]model.Finding{high}, answered(high, triage.NotAffected, triage.Proof{Search: "ui"})))
	requireText(t, issue.Title, "(low)")
	if strings.Contains(issue.Body, "mallory") || strings.Contains(issue.Body, "What people corrected") {
		t.Errorf("the issue repeats a stranger:\n%s", issue.Body)
	}
}

func TestWhatACorrectionHasToSay(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct{ text, verdict, reason, problem string }{
		"one line":           {"/correct affected: visitors reach it", "affected", "visitors reach it", ""},
		"not affected":       {"/correct not affected\nOnly tests use it.", "not affected", "Only tests use it.", ""},
		"other letters":      {"  /Correct NOT-affected in Acme/Web.\nOnly tests use it.", "not affected", "Only tests use it.", ""},
		"the project":        {"/correct affected in `acme/web`\nVisitors reach it.", "affected", "Visitors reach it.", ""},
		"another project":    {"/correct affected in acme/api\nVisitors reach it.", "", "", "not about acme/api"},
		"no reason":          {"/correct affected", "", "", "does not say why"},
		"a hidden reason":    {"/correct affected\n<!-- why -->", "", "", "does not say why"},
		"no answer":          {"/correct\nThat is wrong.", "", "", "the first line has to be"},
		"another answer":     {"/correct affected-ish\nThat is wrong.", "", "", "the first line has to be"},
		"more in the line":   {"/correct affected or not\nWho knows.", "", "", "the first line has to be"},
		"a quote":            {"> /correct affected\n> Visitors reach it.\n\nIs this true?", "", "", "none"},
		"in the middle":      {"I would write\n/correct affected", "", "", "none"},
		"hidden from people": {"<!--\n/correct affected\nVisitors reach it.\n-->\nThanks!", "", "", "none"},
	} {
		tracker, server, at, _ := wrong(t)
		says(server, "kim", at.now, tt.text)
		all := corrections(t, tracker)
		if tt.problem == "none" {
			if len(all) != 0 {
				t.Errorf("%s: %+v", name, all)
			}
			continue
		}
		if len(all) != 1 {
			t.Errorf("%s: %+v", name, all)
			continue
		}
		got := all[0]
		if (got.Problem == "") != (tt.problem == "") || !strings.Contains(got.Problem, tt.problem) {
			t.Errorf("%s: the problem is %q", name, got.Problem)
		}
		if tt.problem == "" && (string(got.Verdict) != tt.verdict || got.Reason != tt.reason) {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestACorrectionNamesOneOfSeveralProjects(t *testing.T) {
	t.Parallel()
	tracker, server, at, high := wrong(t)
	both := results(map[string][]model.Finding{"acme/web": {high}, "acme/api": {high}})
	says(server, "kim", at.now.Add(-time.Hour), "/correct affected\nVisitors reach it.") // when it was only about acme/web
	sync(t, tracker, both)
	at.now = at.now.Add(time.Hour)
	says(server, "kim", at.now, "/correct not affected\nOnly tests use it.")
	says(server, "kim", at.now, "/correct not affected in acme/api\nOnly tests use it.")
	sync(t, tracker, both)
	requireText(t, server.Issues[0].Body, "acme/web is **affected**", "acme/api is **not affected**", "does not count: the issue is about several projects; name one")

	at.now = at.now.Add(time.Hour)
	says(server, "kim", at.now, "/correct not affected in acme/web\nI was wrong.")
	got := map[string]triage.Verdict{}
	for _, c := range counting(corrections(t, tracker)) {
		if got[c.Repository] != "" {
			t.Errorf("two count for %s", c.Repository)
		}
		got[c.Repository] = c.Verdict
	}
	if len(got) != 2 || got["acme/web"] != triage.NotAffected || got["acme/api"] != triage.NotAffected {
		t.Errorf("the newest words are %v", got)
	}
}

func TestAnOldCorrectionEnds(t *testing.T) {
	t.Parallel()
	tracker, server, at, _ := wrong(t)
	says(server, "kim", at.now, "/correct affected\nVisitors reach it.")
	at.now = at.now.AddDate(0, 0, CorrectionDays-1)
	if got := corrections(t, tracker); len(got) != 1 {
		t.Errorf("before the end: %+v", got)
	}
	at.now = at.now.AddDate(0, 0, 2)
	if got := corrections(t, tracker); len(got) != 0 {
		t.Errorf("after the end: %+v", got)
	}
	server.Issues[0].Comments[0].UpdatedAt = at.now // an edit renews it
	if got := corrections(t, tracker); len(got) != 1 || !got[0].Written.Equal(at.now) {
		t.Errorf("after an edit: %+v", got)
	}
}

// When GitHub does not answer, nothing may look as if nobody had corrected anything.
func TestUnreadCorrectionsAreNoSilence(t *testing.T) {
	t.Parallel()
	for name, refused := range map[string]string{"the comments": "/issues/comments", "the permission": "/permission"} {
		tracker, server, at, high := wrong(t)
		says(server, "kim", at.now, "/correct affected\nVisitors reach it.")
		run := checked([]model.Finding{high}, answered(high, triage.NotAffected, triage.Proof{Search: "ui"}))
		sync(t, tracker, run)
		before := server.Issues[0].Body
		server.Refuse = func(r *http.Request) bool { return strings.HasSuffix(r.URL.Path, refused) }
		if all, err := tracker.Corrections(t.Context()); err == nil || len(counting(all)) != 0 {
			t.Errorf("%s: %+v, %v", name, all, err)
		}
		run.StartedAt = at.now
		other := finding("CVE-2026-2", model.SeverityHigh)
		run.Repositories[0].Scan.Findings = append(run.Repositories[0].Scan.Findings, other)
		summary, err := tracker.Sync(t.Context(), run, nil)
		if err == nil || summary.Created != 1 || server.Issues[0].Body != before {
			t.Errorf("%s: %+v, %v\n%s", name, summary, err, server.Issues[0].Body)
		}
	}
}

// Comments elsewhere cannot keep an issue from changing.
func TestAnIssueOnlyWaitsForItsOwnCorrections(t *testing.T) {
	t.Parallel()
	tracker, server, at, high := wrong(t)
	says(server, "kim", at.now, "/correct affected\nVisitors reach it.")
	run := checked([]model.Finding{high}, answered(high, triage.NotAffected, triage.Proof{Search: "ui"}))
	sync(t, tracker, run)
	server.Issues = append(server.Issues, &githubtest.Issue{Number: 9, Comments: []github.Comment{
		{ID: 9000, Body: "/correct affected\nLet me in.", User: github.User{Login: "mallory", Type: "User"}, CreatedAt: at.now},
	}})
	server.Refuse = func(r *http.Request) bool { return strings.HasSuffix(r.URL.Path, "/mallory/permission") }
	high.Component.Version = "1.0.9"
	run.Repositories[0].Scan.Findings, run.StartedAt = []model.Finding{high}, at.now
	if _, err := tracker.Sync(t.Context(), run, nil); err == nil {
		t.Error("nobody hears that GitHub did not answer")
	}
	requireText(t, server.Issues[0].Body, "1.0.9", "acme/web is **affected**, says `kim`")
}

// A person can correct an answer and ask for a new one at once.
func TestARequestKnowsTheCorrection(t *testing.T) {
	t.Parallel()
	tracker, server, at, high := wrong(t)
	says(server, "kim", at.now, "/correct affected\nVisitors reach it.")
	says(server, "kim", at.now.AddDate(0, 0, -CorrectionDays-1), "/correct affected\nThis was long ago.")
	refresh(t, tracker, 1, checked([]model.Finding{high}, answered(high, triage.NotAffected, triage.Proof{Search: "ui"})))
	if strings.Contains(server.Issues[0].Body, "long ago") || strings.Contains(server.Issues[0].Body, "does not count") {
		t.Errorf("an old one still counts:\n%s", server.Issues[0].Body)
	}
	requireText(t, server.Issues[0].Title, "(high)")
	requireText(t, server.Issues[0].Body, "acme/web is **affected**, says `kim`")

	server.Refuse = func(r *http.Request) bool { return strings.HasSuffix(r.URL.Path, "/permission") }
	request, err := tracker.Request(t.Context(), 1) // the agent can still look
	if err != nil {
		t.Fatal(err)
	}
	if err := tracker.Refresh(t.Context(), request, checked([]model.Finding{high})); err == nil {
		t.Error("nobody hears that a correction was not read")
	}
	requireText(t, server.Issues[0].Body, "acme/web is **affected**, says `kim`")
}
