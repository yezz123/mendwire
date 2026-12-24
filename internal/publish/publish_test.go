package publish

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"path"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/ci"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/fix"
	"github.com/yezz123/mendwire/internal/githubtest"
	"github.com/yezz123/mendwire/internal/gittest"
	"github.com/yezz123/mendwire/internal/gitx"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/proposal"
	"github.com/yezz123/mendwire/internal/triage"
)

const patchFile = "0123456789abcdef.patch"

// scenario is a project on disk, the fake GitHub, and a bundle for them.
type scenario struct {
	t         *testing.T
	server    *githubtest.Server
	origin    string
	dir       string
	publisher *Publisher
}

func newScenario(t *testing.T) *scenario {
	t.Helper()
	files := map[string]string{"package.json": `{"next":"1"}` + "\n", "old.txt": "x\n"}
	s := &scenario{t: t, server: githubtest.New(t), origin: gittest.Repository(t, files), dir: t.TempDir()}
	cfg := config.Default()
	cfg.Mode = config.ModePullRequest
	cfg.Repositories = []config.Repository{{Name: "acme/web"}}
	s.publisher = &Publisher{
		GitHub: s.server.Client(), Config: cfg, Runner: execx.System{}, Token: githubtest.Token,
		CloneURL: func(string) string { return s.origin }, Log: slog.New(slog.DiscardHandler),
	}
	return s
}

// change records an edit of the project as the bundle's patch.
func (s *scenario) change(edit func(dir string)) {
	s.t.Helper()
	repo, err := gitx.Clone(context.Background(), execx.System{}, s.origin, "", "", filepath.Join(s.t.TempDir(), "c"))
	if err != nil {
		s.t.Fatal(err)
	}
	edit(repo.Dir)
	if err := repo.WritePatch(context.Background(), filepath.Join(s.dir, patchFile)); err != nil {
		s.t.Fatal(err)
	}
}

func (s *scenario) update(version string) bundle.Fix {
	s.change(func(dir string) { gittest.Write(s.t, dir, "package.json", `{"next":"`+version+`"}`+"\n") })
	component := model.Component{Kind: model.KindPackage, Ecosystem: "npm", Name: "@acme/next", Version: "1.0.0", Path: "package.json"}
	finding := model.Finding{Component: component, FixedVersion: version, Advisory: model.Advisory{
		ID: "CVE-2026-1", Summary: "Bad @octocat <b>", URL: "https://osv.dev/1", Severity: model.SeverityHigh, Briefing: "https://zw.test/1",
	}}
	return bundle.Fix{
		Plan: fix.Plans([]model.Finding{finding})[0],
		Outcome: fix.Outcome{
			Status: fix.StatusFixed, Installed: []string{version}, Files: map[string]fix.Effect{component.Path: {Installed: []string{version}, Gone: []string{"1.0.0"}}},
			Resolved: []model.Finding{finding}, Commands: []string{"npm update"},
		},
		Tests: bundle.Tests{Before: bundle.TestsPassed, After: bundle.TestsPassed}, Patch: patchFile,
	}
}

func (s *scenario) publish(item bundle.Fix) Result {
	s.t.Helper()
	return s.publishAt(time.Time{}, item)
}

// publishAt publishes the result of a run that began at the given time.
func (s *scenario) publishAt(started time.Time, item bundle.Fix) Result {
	s.t.Helper()
	run := bundle.Bundle{StartedAt: started, Repositories: []bundle.Repository{{Name: "acme/web", Fixes: []bundle.Fix{item}}}}
	results, err := s.publisher.Publish(context.Background(), s.dir, run)
	if err != nil {
		s.t.Fatal(err)
	}
	return results[0]
}

func (s *scenario) want(result Result, status Status, reason string) {
	s.t.Helper()
	if result.Status != status || !strings.Contains(result.Reason, reason) {
		s.t.Errorf("result = %+v, want %s %q", result, status, reason)
	}
}

func TestPullRequestLifecycle(t *testing.T) {
	t.Parallel()
	s := newScenario(t)

	s.want(s.publish(s.update("2.0.0")), StatusCreated, "")
	pull := s.server.Pulls[0]
	if pull.Title != "[mendwire] Fix CVE-2026-1 in @acme/next: update to 2.0.0" || pull.Head.Ref != "mendwire/npm/acme-next" || pull.Draft {
		t.Errorf("pull request = %+v", pull)
	}
	for _, want := range []string{"Tests pass with this update.", "new major version", "[urgent](https://zw.test/1)", "npm update"} {
		if !strings.Contains(pull.Body, want) {
			t.Errorf("missing %q in:\n%s", want, pull.Body)
		}
	}
	if strings.Contains(pull.Body, "@octocat") || strings.Contains(pull.Body, "<b>") {
		t.Errorf("outside text is not escaped:\n%s", pull.Body)
	}
	commit := s.server.Commits[pull.Head.SHA]
	if commit.Files["package.json"] != `{"next":"2.0.0"}`+"\n" || len(commit.Files) != 1 || !strings.Contains(commit.Message, "- CVE-2026-1") {
		t.Errorf("commit = %+v", commit)
	}
	if len(s.server.Branches) != 1 {
		t.Errorf("branches left behind: %v", s.server.Branches)
	}

	s.want(s.publish(s.update("2.0.0")), StatusUnchanged, "")
	first := pull.Head.SHA
	s.want(s.publish(s.update("2.0.1")), StatusUpdated, "")
	if len(s.server.Pulls) != 1 || pull.Head.SHA == first || !strings.HasSuffix(pull.Title, "2.0.1") {
		t.Errorf("after the update: %+v", pull)
	}

	pull.Head.SHA = "someone-pushed" // a person works on the branch
	s.want(s.publish(s.update("2.0.2")), StatusSkipped, "someone else")

	pull.State = "closed"
	s.want(s.publish(s.update("2.0.1")), StatusSkipped, "was closed")
	s.want(s.publish(s.update("2.0.3")), StatusCreated, "") // a newer fix is a new decision
	if len(s.server.Pulls) != 2 || s.server.Pulls[1].Head.SHA != s.server.Branches["mendwire/npm/acme-next"] {
		t.Errorf("pull requests = %+v", s.server.Pulls)
	}
}

func TestAClosedPullRequestWaitsForNobody(t *testing.T) {
	t.Parallel()
	s := newScenario(t)
	want := func(item bundle.Fix, url string, closed bool) {
		t.Helper()
		if got := s.publish(item); got.URL != url || got.Closed != closed {
			t.Errorf("%s: %+v, want URL %q, closed %t", item.Plan.To(), got, url, closed)
		}
	}
	const first, second = "https://github.test/pull/1", "https://github.test/pull/2"
	item := s.update("2.0.0")
	want(item, first, false)
	want(item, first, false)
	s.server.Pulls[0].State = "closed" // by a person, so nobody wants this version
	want(item, first, true)

	newer := s.update("2.0.1")
	failed := newer
	failed.Patch = ""
	want(failed, "", true) // the old one says nothing about this version
	want(newer, second, false)
	s.server.Pulls[1].State, s.server.Pulls[1].MergedAt = "closed", new(time.Now())
	failed.Plan = s.update("2.0.2").Plan
	want(failed, "", true)
}

func TestTheSameChangeCanFixMore(t *testing.T) {
	t.Parallel()
	s := newScenario(t)
	item := s.update("2.0.0")
	s.publish(item)
	another := item.Outcome.Resolved[0]
	another.Advisory.ID = "CVE-2026-2"
	item.Outcome.Resolved = append(item.Outcome.Resolved, another)
	item.Plan.Findings = append(item.Plan.Findings, another)
	s.want(s.publish(item), StatusUpdated, "")
	if text := s.server.Pulls[0].Body; !strings.Contains(text, "| [CVE-2026-2]") {
		t.Errorf("the text does not mention it:\n%s", text)
	}
}

// A part is better than nothing, but people still wait for the rest.
func TestAnUpdateThatFixesOnlyAPart(t *testing.T) {
	t.Parallel()
	s := newScenario(t)
	part, complete := s.update("2.0.0"), s.update("2.0.1")
	part.Plan = complete.Plan // which needs 2.0.1
	another := part.Outcome.Resolved[0]
	another.Advisory.ID = "CVE-2026-2"
	part.Outcome.Status, part.Outcome.Remaining = fix.StatusPartial, []model.Finding{another}
	part.Outcome.Files = map[string]fix.Effect{"package.json": {Installed: []string{"2.0.0"}, Gone: []string{"1.0.0"}, Left: []string{"CVE-2026-2"}}}
	upToDate := part
	upToDate.Patch, upToDate.Skipped = "", "a pull request is open"
	publish := func(item bundle.Fix, version string) Result {
		t.Helper()
		s.change(func(dir string) { gittest.Write(t, dir, "package.json", `{"next":"`+version+`"}`+"\n") })
		return s.publish(item)
	}
	for _, tt := range []struct {
		item    bundle.Fix
		version string
		status  Status
		both    bool
	}{
		{part, "2.0.0", StatusCreated, false},
		{part, "2.0.0", StatusUnchanged, false},
		{upToDate, "2.0.0", StatusUnchanged, false},
		{complete, "2.0.1", StatusUpdated, true},
	} {
		result := publish(tt.item, tt.version)
		s.want(result, tt.status, "")
		if !result.Open.Fixes(part.Outcome.Resolved[0]) || result.Open.Fixes(another) != tt.both {
			t.Errorf("%s: %+v, fixes both = %t", tt.status, result.Open, !tt.both)
		}
	}
	s.wantVersion("2.0.1")

	s.server.Pulls = nil
	s.want(publish(part, "2.0.0"), StatusCreated, "")
	head := s.server.Pulls[0].Head.SHA
	s.server.Pulls[0].Head.SHA = "someone-pushed" // and may have fixed the rest
	edited := publish(part, "2.0.0")
	if s.want(edited, StatusSkipped, "someone else"); edited.Open != nil {
		t.Errorf("nobody can tell what it fixes: %+v", edited.Open)
	}
	s.server.Pulls[0].Head.SHA, s.server.Pulls[0].State = head, "closed" // by a person
	s.want(publish(part, "2.0.0"), StatusSkipped, "only a part can be fixed, and a pull request for that was closed")
	s.want(publish(complete, "2.0.1"), StatusCreated, "")
	s.server.Pulls[1].State = "closed"
	s.want(publish(complete, "2.0.1"), StatusSkipped, "a pull request for this version was closed")
}

// Until an update has worked, the version before counts, with its failing checks.
func TestAResultDescribesTheOpenPullRequest(t *testing.T) {
	t.Parallel()
	s := newScenario(t)
	first := s.update("2.0.0")
	s.publish(first)
	news := s.news(first, ci.Check{Name: "test"})
	s.publish(news)
	newer := s.update("2.0.1")
	failed, repaired := newer, newer
	failed.Patch, failed.Outcome = "", fix.Outcome{Status: fix.StatusFailed, Detail: "npm: exit status 1"}
	repaired.Checks = news.Checks
	for _, tt := range []struct {
		item    bundle.Fix
		refuse  string // the method of the requests that fail, or the end of their path
		status  Status
		reason  string
		updated bool
	}{
		{failed, "", StatusSkipped, "npm: exit status 1", false},
		{newer, http.MethodPatch, StatusFailed, "403", false},
		{repaired, "comments", StatusFailed, "403", true}, // after the update
		{newer, "", StatusUnchanged, "", true},
	} {
		s.server.Refuse = func(r *http.Request) bool { return r.Method == tt.refuse || path.Base(r.URL.Path) == tt.refuse }
		got := s.publish(tt.item)
		s.want(got, tt.status, tt.reason)
		if got.URL != "https://github.test/pull/1" || got.Open.Fixes(newer.Plan.Findings[0]) != tt.updated || got.ChecksFail == tt.updated {
			t.Errorf("%s: %+v, updated = %t", tt.status, got, tt.updated)
		}
	}
}

// Issues need to know what an update does to each file. The text says it as long
// as GitHub accepts the length.
func TestThePullRequestNamesEachFile(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		files int
		named bool
	}{"room for one list": {600, true}, "no room": {2000, false}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newScenario(t)
			for _, version := range []string{"2.0.0", "2.0.1"} {
				item := s.update(version)
				for i := range tt.files {
					item.Outcome.Files[fmt.Sprintf("packages/number-%d/package-lock.json", i)] = fix.Effect{Installed: []string{version}, Gone: []string{"1.0.0"}}
				}
				got := s.publish(item)
				if pull := s.server.Pulls[0]; !strings.HasSuffix(pull.Title, version) || len(pull.Body) > maxText {
					t.Fatalf("%+v, title %q, %d characters", got, pull.Title, len(pull.Body))
				}
				open, err := proposal.Find(t.Context(), s.publisher.GitHub, "acme/web", item.Plan)
				if err != nil {
					t.Fatal(err)
				}
				for _, record := range []proposal.Record{*got.Open, open.Record} {
					if (record.Files != nil) != tt.named || tt.named && len(record.Files) != tt.files+1 || !record.Fixes(item.Plan.Findings[0]) {
						t.Errorf("%s: %d files in the record", version, len(record.Files))
					}
				}
			}
		})
	}
}

// The project's code can change too, so the same update can pass one day.
func TestADraftIsReadyWhenTheTestsPass(t *testing.T) {
	t.Parallel()
	s := newScenario(t)
	item := s.update("2.0.0")
	item.Tests = bundle.Tests{Before: bundle.TestsPassed, After: bundle.TestsFailed}
	s.want(s.publish(item), StatusCreated, "")
	s.want(s.publish(item), StatusUnchanged, "")
	item.Tests.After = bundle.TestsPassed
	s.want(s.publish(item), StatusUpdated, "")
	if pull := s.server.Pulls[0]; pull.Draft || !strings.Contains(pull.Body, "Tests pass with this update.") {
		t.Errorf("draft = %t, body:\n%s", pull.Draft, pull.Body)
	}
	s.want(s.publish(item), StatusUnchanged, "")
}

func TestFailingTestsMakeADraft(t *testing.T) {
	t.Parallel()
	for _, noDrafts := range []bool{false, true} {
		s := newScenario(t)
		s.server.NoDrafts = noDrafts
		item := s.update("2.0.0")
		item.Tests = bundle.Tests{Before: bundle.TestsPassed, After: bundle.TestsFailed, Output: "```\nboom"}
		s.want(s.publish(item), StatusCreated, "")
		pull := s.server.Pulls[0]
		if pull.Draft == noDrafts || !strings.Contains(pull.Body, "Tests fail with this update") || !strings.Contains(pull.Body, "````text\n```\nboom") {
			t.Errorf("draft = %v, body:\n%s", pull.Draft, pull.Body)
		}
	}
}

// GitHub refuses a title with more than 256 characters.
func TestATitleFits(t *testing.T) {
	t.Parallel()
	s := newScenario(t)
	item := s.update("2.0.0")
	item.Plan.Name = strings.Repeat("x", 300)
	s.want(s.publish(item), StatusCreated, "")
	if title := s.server.Pulls[0].Title; !strings.HasPrefix(title, "[mendwire] Fix CVE-2026-1 in x") || !strings.HasSuffix(title, "x…") {
		t.Errorf("title = %s", title)
	}
}

// The run obeys the limit, but it also ran other people's code.
func TestPullRequestsAreLimited(t *testing.T) {
	t.Parallel()
	s := newScenario(t)
	s.publisher.Config.Limits.PullRequests = 1
	first := s.update("2.0.0")
	idle, second := first, first
	idle.Plan.Name, idle.Patch, idle.Skipped = "@acme/idle", "", "npm cannot find it" // needs no pull request, so it does not count
	second.Plan.Name = "@acme/second"
	last := idle
	last.Plan.Name = "@acme/last"
	results, err := s.publisher.Publish(t.Context(), s.dir, bundle.Bundle{Repositories: []bundle.Repository{
		{Name: "acme/web", Fixes: []bundle.Fix{idle, first, second, last}},
	}})
	if err != nil || len(results) != 4 {
		t.Fatalf("results = %+v, %v", results, err)
	}
	s.want(results[1], StatusCreated, "")
	s.want(results[2], StatusSkipped, "over the limit for one run")
	s.want(results[3], StatusSkipped, "npm cannot find it")
	if len(s.server.Pulls) != 1 || len(s.server.Commits) != 1 {
		t.Errorf("%d pull requests and %d commits", len(s.server.Pulls), len(s.server.Commits))
	}
}

// Two names can have the same branch, such as @koa/router and koa-router. The
// first one is more urgent, and must not make room for the other in the same run.
func TestABranchHasOneResult(t *testing.T) {
	t.Parallel()
	s := newScenario(t)
	first := s.update("2.0.0")
	second := first
	second.Plan.Name = "acme-next"
	for range 2 {
		results, err := s.publisher.Publish(t.Context(), s.dir, bundle.Bundle{Repositories: []bundle.Repository{
			{Name: "acme/web", Fixes: []bundle.Fix{first, second}},
		}})
		if err != nil || len(results) != 2 {
			t.Fatalf("results = %+v, %v", results, err)
		}
		s.want(results[1], StatusSkipped, "another result of this run has the same branch")
		if len(s.server.Pulls) != 1 || !strings.Contains(s.server.Pulls[0].Title, "@acme/next") || len(s.server.Commits) != 1 {
			t.Errorf("%d commits, pull requests = %+v", len(s.server.Commits), s.server.Pulls)
		}
	}
}

// wantVersion checks that the text, the branch and the pull request agree.
func (s *scenario) wantVersion(version string) {
	s.t.Helper()
	pull, head := s.server.Pulls[0], s.server.Branches["mendwire/npm/acme-next"]
	if !strings.HasSuffix(pull.Title, version) || pull.Head.SHA != head || !strings.Contains(s.server.Commits[head].Files["package.json"], version) {
		s.t.Errorf("want %s: %+v, commit = %+v", version, pull, s.server.Commits[head])
	}
}

// stopAt publishes an update, but the run stops while it sends a certain write.
func (s *scenario) stopAt(item bundle.Fix, last int, arrives bool) {
	s.t.Helper()
	ctx, stop := context.WithCancel(s.t.Context())
	defer stop()
	writes := 0
	s.server.Refuse = func(r *http.Request) bool {
		if r.Method != http.MethodGet {
			writes++
		}
		if writes != last || r.Method == http.MethodGet {
			return false
		}
		stop()
		return !arrives
	}
	_, err := s.publisher.Publish(ctx, s.dir, bundle.Bundle{Repositories: []bundle.Repository{{Name: "acme/web", Fixes: []bundle.Fix{item}}}})
	if !errors.Is(err, context.Canceled) {
		s.t.Errorf("the run did not stop: %v", err)
	}
	s.server.Refuse = nil
}

// GitHub refuses a text of more than 65,536 characters. A project can have
// hundreds of lock files, and an old package hundreds of vulnerabilities.
func TestLongListsFitIntoAPullRequest(t *testing.T) {
	t.Parallel()
	s := newScenario(t)
	s.server.Private, s.publisher.Config.Triage.Mode = true, config.TriageLead
	item := s.update("2.0.0")
	finding := item.Outcome.Resolved[0]
	item.Outcome.Status, item.Outcome.Resolved = fix.StatusPartial, nil
	var answers []triage.Answer
	for i := range 500 {
		finding.Component.Path = fmt.Sprintf("packages/number-%d/with/a/long/name/package-lock.json", i)
		finding.Advisory.ID = fmt.Sprintf("CVE-2026-%d", 1000+i)
		item.Outcome.Resolved = append(item.Outcome.Resolved, finding)
		item.Outcome.Introduced = append(item.Outcome.Introduced, finding)
		left := finding
		left.Advisory.ID = fmt.Sprintf("CVE-2025-%d", 1000+i)
		item.Outcome.Remaining = append(item.Outcome.Remaining, left)
		answers = append(answers, triage.Answer{
			Vulnerability: finding.Advisory.ID, Ecosystem: "npm", Package: "@acme/next", Verdict: triage.Affected, Reason: strings.Repeat("A reason. ", 60),
		})
	}
	run := bundle.Bundle{Repositories: []bundle.Repository{{Name: "acme/web", Fixes: []bundle.Fix{item}, Triage: triage.Result{Answers: answers}}}}
	results, err := s.publisher.Publish(t.Context(), s.dir, run)
	if err != nil || results[0].Status != StatusCreated {
		t.Fatalf("%v, %+v", err, results)
	}
	text := s.server.Pulls[0].Body
	for _, want := range []string{"/number-29/with/a/long/name/package-lock.json`, and 470 more.\n", "[CVE-2026-1029](https://osv.dev/1) in `@acme/next@1.0.0`, and 470 more.\n", "| [CVE-2026-1029]", "\nand 470 more.\n", "\n- and 470 more\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
	if got := strings.Count(text, "\n- CVE-2026-"); got != maxListed {
		t.Errorf("%d answers", got)
	}
}

func TestNothingToPropose(t *testing.T) {
	t.Parallel()
	s := newScenario(t)
	plan := s.update("2.0.0").Plan
	tests := map[string]bundle.Fix{
		"npm cannot find it":                             {Outcome: fix.Outcome{Detail: "npm cannot find it\nnpm error code ETARGET"}},
		"the project must build":                         {Outcome: fix.Outcome{Detail: "npm cannot find it"}, Skipped: "the project must build"},
		"the update did not resolve the vulnerabilities": {},
	}
	for want, item := range tests {
		for _, workaround := range []bool{false, true} {
			item.Plan = plan
			item.Plan.Workaround = workaround
			if got := s.publish(item); got.Status != StatusSkipped || got.Reason != want {
				t.Errorf("result = %+v, want %q", got, want)
			}
		}
	}
	if s.server.Writes != 0 {
		t.Errorf("%d writes reached GitHub", s.server.Writes)
	}

	s.want(s.publish(s.update("2.0.0")), StatusCreated, "") // an open pull request does not change the answer
	s.want(s.publish(bundle.Fix{Plan: plan}), StatusSkipped, "the update did not resolve the vulnerabilities")
}

func TestTheBundleCannotChooseRepositories(t *testing.T) {
	t.Parallel()
	s := newScenario(t)
	_, err := s.publisher.Publish(context.Background(), s.dir, bundle.Bundle{Repositories: []bundle.Repository{{Name: "acme/other"}}})
	if err == nil {
		t.Error("a repository outside the configuration was accepted")
	}
	s.publisher.Config.Mode = config.ModeReport
	results, err := s.publisher.Publish(context.Background(), s.dir, bundle.Bundle{Repositories: []bundle.Repository{{Name: "acme/web", Fixes: []bundle.Fix{s.update("2.0.0")}}}})
	if err != nil || len(results) != 0 || s.server.Writes != 0 {
		t.Errorf("report mode wrote: %v, %v, %d writes", results, err, s.server.Writes)
	}
}

// GitHub can repeat the job that publishes the results of a run, also after a
// newer run.
func TestLateResultsChangeNoPullRequest(t *testing.T) {
	t.Parallel()
	s := newScenario(t)
	const late = "a newer run has already changed the pull request"
	at := func(hour int) time.Time { return time.Date(2026, 12, 1, hour, 0, 0, 0, time.UTC) }
	s.want(s.publishAt(at(1), s.update("2.0.0")), StatusCreated, "")
	s.want(s.publishAt(at(3), s.update("2.0.1")), StatusUpdated, "")
	s.want(s.publishAt(at(2), s.update("2.0.0")), StatusSkipped, late)
	s.wantVersion("2.0.1")
	newest := s.update("2.0.1")
	s.want(s.publishAt(at(3), newest), StatusUnchanged, "") // the same run again

	failing := s.news(newest, ci.Check{Name: "test"})
	s.publishAt(at(5), failing)
	s.publishAt(at(7), s.news(newest))
	s.want(s.publishAt(at(6), failing), StatusSkipped, late)
	if comments := s.server.PullComments[1]; len(comments) != 2 || s.server.Pulls[0].Draft {
		t.Errorf("%d comments, draft = %t", len(comments), s.server.Pulls[0].Draft)
	}

	s.server.Pulls[0].State, s.server.Pulls[0].MergedAt = "closed", new(at(8))
	s.want(s.publishAt(at(6), s.update("2.0.0")), StatusSkipped, late)
	s.want(s.publishAt(at(9), s.update("2.0.2")), StatusCreated, "")
	s.publishAt(time.Now().AddDate(9, 0, 0), s.update("2.0.3")) // a wrong clock does not count for years
	s.want(s.publishAt(at(10), s.update("2.0.4")), StatusUpdated, "")
}
