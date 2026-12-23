package publish

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/ci"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/fix"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/githubtest"
	"github.com/yezz123/mendwire/internal/gitx"
	"github.com/yezz123/mendwire/internal/model"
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
	s := &scenario{t: t, server: githubtest.New(t), origin: t.TempDir(), dir: t.TempDir()}
	s.write(s.origin, "package.json", `{"next":"1"}`+"\n")
	s.write(s.origin, "old.txt", "x\n")
	s.git("init", "--quiet", "--initial-branch", "main")
	s.git("add", "--all")
	s.git("-c", "user.name=t", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "first")
	cfg := config.Default()
	cfg.Mode = config.ModePullRequest
	cfg.Repositories = []config.Repository{{Name: "acme/web"}}
	s.publisher = &Publisher{
		GitHub: s.server.Client(), Config: cfg, Tools: execx.System{}, Token: githubtest.Token,
		CloneURL: func(string) string { return s.origin }, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	return s
}

func (s *scenario) write(dir, name, text string) {
	s.t.Helper()
	full := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
		s.t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(text), 0o644); err != nil {
		s.t.Fatal(err)
	}
}

func (s *scenario) git(args ...string) {
	s.t.Helper()
	command := exec.Command("git", args...)
	command.Dir = s.origin
	if output, err := command.CombinedOutput(); err != nil {
		s.t.Fatalf("git %v: %v\n%s", args, err, output)
	}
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
	s.change(func(dir string) { s.write(dir, "package.json", `{"next":"`+version+`"}`+"\n") })
	component := model.Component{Kind: model.KindPackage, Ecosystem: "npm", Name: "@acme/next", Version: "1.0.0", Path: "package.json"}
	finding := model.Finding{Component: component, FixedVersion: version, Advisory: model.Advisory{
		ID: "CVE-2026-1", Summary: "Bad @octocat <b>", URL: "https://osv.dev/1", Severity: model.SeverityHigh, Briefing: "https://zw.test/1",
	}}
	return bundle.Fix{
		Plan:    fix.Plans([]model.Finding{finding})[0],
		Outcome: fix.Outcome{Status: fix.StatusFixed, Installed: []string{version}, Resolved: []model.Finding{finding}, Commands: []string{"npm update"}},
		Tests:   bundle.Tests{Before: bundle.TestsPassed, After: bundle.TestsPassed}, Patch: patchFile,
	}
}

func (s *scenario) publish(item bundle.Fix) Result {
	s.t.Helper()
	results, err := s.publisher.Publish(context.Background(), s.dir, bundle.Bundle{Repositories: []bundle.Repository{{Name: "acme/web", Fixes: []bundle.Fix{item}}}})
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

func TestTheDraftStateFollowsTheTests(t *testing.T) {
	t.Parallel()
	const (
		passes  = "a version that passes the tests"
		breaks  = "a version that breaks the tests"
		neither = "a version with tests that also fail without it"
		checks  = "the project's own checks fail"
		person  = "a person makes it a draft"
	)
	type step struct {
		what  string
		draft bool
	}
	for name, steps := range map[string][]step{
		"good, bad, good":          {{passes, false}, {breaks, true}, {passes, false}},
		"bad, worse, unknown":      {{breaks, true}, {breaks, true}, {neither, false}},
		"the checks failed before": {{passes, false}, {checks, true}, {breaks, true}, {passes, false}},
		"a person's draft":         {{passes, false}, {person, true}, {passes, true}, {breaks, true}, {passes, true}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newScenario(t)
			for i, step := range steps {
				item := s.update(fmt.Sprintf("2.0.%d", i))
				switch step.what {
				case person:
					s.server.Pulls[0].Draft = true
				case checks:
					s.publish(s.news(item, ci.Check{Name: "test"}))
				case breaks:
					item.Tests.After = bundle.TestsFailed
					s.publish(item)
				case neither:
					item.Tests = bundle.Tests{Before: bundle.TestsFailed, After: bundle.TestsFailed}
					s.publish(item)
				default:
					s.publish(item)
				}
				if got := s.server.Pulls[0].Draft; got != step.draft {
					t.Errorf("step %d, %s: draft = %t", i+1, step.what, got)
				}
			}
			if len(s.server.Pulls) != 1 {
				t.Errorf("%d pull requests", len(s.server.Pulls))
			}
		})
	}
}

func TestUnsafeChangesAreRefused(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		edit   func(s *scenario, dir string)
		reason string
	}{
		{"workflow", func(s *scenario, dir string) { s.write(dir, ".github/workflows/x.yml", "on: push\n") }, "protected files"},
		{"link", func(s *scenario, dir string) {
			if err := os.Symlink("/etc/passwd", filepath.Join(dir, "x")); err != nil {
				s.t.Skip(err)
			}
		}, "file types"},
		{"executable", func(s *scenario, dir string) {
			s.write(dir, "x.sh", "rm")
			if err := os.Chmod(filepath.Join(dir, "x.sh"), 0o755); err != nil {
				s.t.Fatal(err)
			}
		}, "permissions"},
		{"large", func(s *scenario, dir string) {
			s.write(dir, "zeros", "")
			if err := os.Truncate(filepath.Join(dir, "zeros"), maxCommitSize+1); err != nil {
				s.t.Fatal(err)
			}
		}, "larger than 32 MB"}, // the patch is small, because Git packs it
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s := newScenario(t)
			item := s.update("2.0.0")
			s.change(func(dir string) { tt.edit(s, dir) })
			s.want(s.publish(item), StatusFailed, tt.reason)
			if s.server.Writes != 0 {
				t.Errorf("%d writes reached GitHub", s.server.Writes)
			}
		})
	}
}

// A small patch can make a huge file, which must not fill the memory first.
func TestTheSizeOfFilesCountsBeforeTheirText(t *testing.T) {
	t.Parallel()
	s := &scenario{t: t}
	dir := t.TempDir()
	s.write(dir, "small", "text")
	s.write(dir, "huge", "")
	if err := errors.Join(os.Truncate(filepath.Join(dir, "huge"), maxCommitSize), os.Chmod(filepath.Join(dir, "huge"), 0o200)); err != nil {
		t.Fatal(err)
	}
	contents, deleted, err := readFiles(dir, []string{"small", "gone"})
	if err != nil || len(contents) != 1 || string(contents["small"]) != "text" || !slices.Equal(deleted, []string{"gone"}) {
		t.Errorf("contents = %q, deleted = %q, %v", contents, deleted, err)
	}
	if _, _, err := readFiles(dir, []string{"caf\xe9.txt"}); err == nil || !strings.Contains(err.Error(), "is not UTF-8") {
		t.Errorf("a name in another encoding: %v", err)
	}
	if _, _, err := readFiles(dir, []string{"small", "huge"}); err == nil || err.Error() != "the change is larger than 32 MB" {
		t.Errorf("reading files that are too large together: %v", err)
	}
}

func TestDeletedFilesAndMovedBase(t *testing.T) {
	t.Parallel()
	s := newScenario(t)
	item := s.update("2.0.0")
	s.change(func(dir string) {
		if err := os.Remove(filepath.Join(dir, "old.txt")); err != nil {
			t.Fatal(err)
		}
	})
	s.want(s.publish(item), StatusCreated, "")
	if commit := s.server.Commits[s.server.Pulls[0].Head.SHA]; len(commit.Deleted) != 1 || commit.Deleted[0] != "old.txt" {
		t.Errorf("commit = %+v", commit)
	}

	moved := newScenario(t)
	item = moved.update("2.0.0")
	moved.write(moved.origin, "package.json", "something else\n")
	moved.git("-c", "user.name=t", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false", "commit", "--quiet", "-am", "second")
	moved.want(moved.publish(item), StatusFailed, "changed since the run")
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

func TestNoTemporaryBranchStaysAfterAFailure(t *testing.T) {
	t.Parallel()
	for name, stops := range map[string]bool{"GitHub refuses the commit": false, "the run stops": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newScenario(t)
			item := s.update("2.0.0")
			ctx, stop := context.WithCancel(t.Context())
			defer stop()
			s.server.Refuse = func(r *http.Request) bool {
				if r.URL.Path != "/graphql" { // which makes the commit
					return false
				}
				if stops {
					stop()
				}
				return true
			}
			results, err := s.publisher.Publish(ctx, s.dir, bundle.Bundle{Repositories: []bundle.Repository{{Name: "acme/web", Fixes: []bundle.Fix{item}}}})
			if errors.Is(err, context.Canceled) != stops || (len(results) == 0) != stops {
				t.Errorf("results = %+v, %v", results, err)
			}
			if len(s.server.Branches) != 0 {
				t.Errorf("branches = %v", s.server.Branches)
			}
		})
	}
}

// Preparing a commit takes a while. What a person does with the pull request in
// the meantime must not get lost.
func TestAPersonCanBeFaster(t *testing.T) {
	t.Parallel()
	const branch = "mendwire/npm/acme-next"
	for name, act := range map[string]func(*scenario){
		"pushes": func(s *scenario) { s.server.Branches[branch], s.server.Pulls[0].Head.SHA = "theirs", "theirs" },
		"closes": func(s *scenario) { s.server.Pulls[0].State = "closed" },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newScenario(t)
			s.publish(s.update("2.0.0"))
			item := s.update("2.0.1")
			var before github.PullRequest
			s.server.Refuse = func(r *http.Request) bool {
				if r.URL.Path == "/graphql" { // which makes the commit
					act(s)
					before = *s.server.Pulls[0]
				}
				return false
			}
			s.want(s.publish(item), StatusSkipped, "someone else has worked on this pull request")
			if after := *s.server.Pulls[0]; after != before || s.server.Branches[branch] != before.Head.SHA || len(s.server.Branches) != 1 {
				t.Errorf("before: %+v\nafter: %+v, branches = %v", before, after, s.server.Branches)
			}
		})
	}
}

// The next run has to finish an update, wherever the last one stopped. It must
// not take the pull request for someone else's.
func TestAnInterruptedUpdateIsFinishedLater(t *testing.T) {
	t.Parallel()
	for i := range 6 {
		// The third write is the text, then comes the draft state, then the branch.
		last, arrives := 3+i/2, i%2 == 1
		t.Run(fmt.Sprintf("write %d, arrives %t", last, arrives), func(t *testing.T) {
			t.Parallel()
			s := newScenario(t)
			s.publish(s.update("2.0.0"))

			item := s.update("2.0.1")
			item.Tests.After = bundle.TestsFailed
			s.stopAt(item, last, arrives)
			s.publish(item)
			s.wantVersion("2.0.1")
			if !s.server.Pulls[0].Draft {
				t.Error("a version that breaks the tests is no draft")
			}

			item = s.update("2.0.2")
			s.stopAt(item, last, arrives)
			again := s.publish(item)
			s.wantVersion("2.0.2")
			// If the branch had moved already, a good version may stay a draft. The
			// other order could show the bad version as ready.
			if s.server.Pulls[0].Draft && again.Status != StatusUnchanged {
				t.Errorf("a good version is still a draft: %+v", again)
			}
			s.want(s.publish(item), StatusUnchanged, "")
			if len(s.server.Pulls) != 1 || len(s.server.Branches) != 1 {
				t.Errorf("%d pull requests, branches = %v", len(s.server.Pulls), s.server.Branches)
			}
		})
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

// Some repositories forbid to replace a branch. The old text is right as long as
// the branch has the old version.
func TestARefusedUpdateChangesNothing(t *testing.T) {
	t.Parallel()
	for _, path := range []string{"/pulls/1", "/heads/mendwire/npm/acme-next"} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			s := newScenario(t)
			s.publish(s.update("2.0.0"))
			before := *s.server.Pulls[0]
			item := s.update("2.0.1")
			item.Tests.After = bundle.TestsFailed
			refused := false
			s.server.Refuse = func(r *http.Request) bool {
				now := !refused && r.Method == http.MethodPatch && strings.HasSuffix(r.URL.Path, path)
				refused = refused || now
				return now
			}
			s.want(s.publish(item), StatusFailed, "403")
			if after := *s.server.Pulls[0]; after != before {
				t.Errorf("before: %+v\nafter: %+v", before, after)
			}
			s.want(s.publish(item), StatusUpdated, "")
		})
	}
}

// GitHub refuses a text of more than 65,536 characters. A project can have
// hundreds of lock files, and an old package hundreds of vulnerabilities.
func TestLongListsFitIntoAPullRequest(t *testing.T) {
	t.Parallel()
	s := newScenario(t)
	s.server.Private, s.publisher.Config.Triage.Mode = true, config.TriageLead
	item := s.update("2.0.0")
	finding := item.Outcome.Resolved[0]
	item.Outcome.Resolved = nil
	var answers []triage.Answer
	for i := range 500 {
		finding.Component.Path = fmt.Sprintf("packages/number-%d/with/a/long/name/package-lock.json", i)
		finding.Advisory.ID = fmt.Sprintf("CVE-2026-%d", 1000+i)
		item.Outcome.Resolved = append(item.Outcome.Resolved, finding)
		item.Outcome.Remaining = append(item.Outcome.Remaining, finding)
		item.Outcome.Introduced = append(item.Outcome.Introduced, finding)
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

func TestATemporaryBranchLeftBehind(t *testing.T) {
	t.Parallel()
	s := newScenario(t)
	const temporary = "mendwire/next/npm/acme-next"
	s.server.Branches[temporary] = strings.Repeat("9", 40)
	s.want(s.publish(s.update("2.0.0")), StatusCreated, "")
	commit := s.server.Commits[s.server.Pulls[0].Head.SHA]
	if _, left := s.server.Branches[temporary]; left || commit.Parent == strings.Repeat("9", 40) {
		t.Errorf("left behind: %v, commit = %+v", left, commit)
	}
}

// GitHub closes a pull request when its branch is gone, which would look as if a
// person had closed it.
func TestATemporaryBranchIsNotTheOneOfAnotherPackage(t *testing.T) {
	t.Parallel()
	s := newScenario(t)
	s.want(s.publish(s.update("2.0.0")), StatusCreated, "") // of @acme/next
	pull := *s.server.Pulls[0]
	other := s.update("2.0.0")
	other.Plan.Name = "acme"
	s.want(s.publish(other), StatusCreated, "")
	if head, left := s.server.Branches[pull.Head.Ref]; !left || head != pull.Head.SHA || len(s.server.Branches) != 2 {
		t.Errorf("branches = %v, want %s at %s", s.server.Branches, pull.Head.Ref, pull.Head.SHA)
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
