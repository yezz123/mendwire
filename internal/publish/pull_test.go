package publish

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/ci"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/githubtest"
	"github.com/yezz123/mendwire/internal/gittest"
	"github.com/yezz123/mendwire/internal/httpx"
)

func TestUnsafeChangesAreRefused(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		edit   func(s *scenario, dir string)
		reason string
	}{
		{"workflow", func(s *scenario, dir string) { gittest.Write(s.t, dir, ".github/workflows/x.yml", "on: push\n") }, "protected files"},
		{"link", func(s *scenario, dir string) {
			if err := os.Symlink("/etc/passwd", filepath.Join(dir, "x")); err != nil {
				s.t.Skip(err)
			}
		}, "file types"},
		{"executable", func(s *scenario, dir string) {
			gittest.Write(s.t, dir, "x.sh", "rm")
			if err := os.Chmod(filepath.Join(dir, "x.sh"), 0o755); err != nil {
				s.t.Fatal(err)
			}
		}, "permissions"},
		{"large", func(s *scenario, dir string) {
			gittest.Write(s.t, dir, "zeros", "")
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

// The results come from a job that ran code of strangers. GitHub finds commands in
// titles and commit messages.
func TestNoCommandForGitHubIsPublished(t *testing.T) {
	t.Parallel()
	const skip, closes = "2.0.0 [skip ci]", "CVE-2026-1\n\nCloses acme/security#12"
	for name, forge := range map[string]func(*bundle.Fix){
		"in the name":             func(item *bundle.Fix) { item.Plan.Name = "@acme/next [skip ci]" },
		"in an installed version": func(item *bundle.Fix) { item.Outcome.Installed = append(item.Outcome.Installed, skip) },
		"in the wanted version":   func(item *bundle.Fix) { item.Outcome.Installed, item.Plan.Findings[0].FixedVersion = nil, skip },
		"in one of two wanted versions": func(item *bundle.Fix) {
			older := item.Plan.Findings[0]
			older.Component.Version, older.FixedVersion = "0.9.0", "0.9.1 [skip ci]"
			item.Outcome.Installed, item.Plan.Findings = nil, append(item.Plan.Findings, older)
		},
		"in a vulnerability":         func(item *bundle.Fix) { item.Outcome.Resolved[0].Advisory.ID = closes },
		"in that of a workaround":    func(item *bundle.Fix) { item.Plan.Workaround, item.Plan.Findings[0].Advisory.ID = true, closes },
		"in a word without any room": func(item *bundle.Fix) { item.Plan.Name = "[skip-ci]" },
		"after the word Fix":         func(item *bundle.Fix) { item.Outcome.Resolved[0].Advisory.ID = "GH-12" },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newScenario(t)
			run := s.workaround()
			item := &run.Repositories[0].Fixes[0]
			*item = s.update("2.0.0")
			forge(item)
			results, err := s.publisher.Publish(t.Context(), s.dir, run)
			if err != nil {
				t.Fatal(err)
			}
			s.want(results[0], StatusFailed, "cannot be the name, the version or the vulnerability of an update")
			if s.server.Writes != 0 {
				t.Errorf("%d writes reached GitHub", s.server.Writes)
			}
		})
	}
}

func TestANameThatIsNotUTF8IsRefused(t *testing.T) {
	t.Parallel()
	if err := allowed([]string{"café.txt", "caf\xe9.txt"}); err == nil || err.Error() != `the file name "caf\xe9.txt" is not UTF-8` {
		t.Error(err)
	}
}

// On disk, such a project has other line ends than in git. Its pull request must
// not change every line.
func TestLineEndsStayAsGitStoresThem(t *testing.T) {
	t.Parallel()
	s := newScenario(t)
	gittest.Write(t, s.origin, ".gitattributes", "* text=auto eol=crlf\n")
	gittest.Commit(t, s.origin)
	item := s.update("2.0.0")
	s.change(func(dir string) { gittest.Write(t, dir, "package.json", `{"next":"2.0.0"}`+"\r\n") })
	s.want(s.publish(item), StatusCreated, "")
	if text := s.server.Commits[s.server.Pulls[0].Head.SHA].Files["package.json"]; text != `{"next":"2.0.0"}`+"\n" {
		t.Errorf("package.json = %q", text)
	}
}

func TestTheConfigurationNamesTheBranch(t *testing.T) {
	t.Parallel()
	s := newScenario(t)
	gittest.Git(t, s.origin, "switch", "--quiet", "--create", "release")
	release := gittest.Commit(t, s.origin)
	gittest.Git(t, s.origin, "switch", "--quiet", "main")
	s.publisher.Config.Repositories[0].Branch = "release"
	s.want(s.publish(s.update("2.0.0")), StatusCreated, "")
	pull := s.server.Pulls[0]
	if base, parent := s.server.Bases[pull.Number], s.server.Commits[pull.Head.SHA].Parent; base != "release" || parent != release {
		t.Errorf("the pull request goes into %q and starts at %s, want release at %s", base, parent, release)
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
	gittest.Write(t, moved.origin, "package.json", "something else\n")
	gittest.Commit(t, moved.origin)
	moved.want(moved.publish(item), StatusFailed, "changed since the run")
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
			first := s.update("2.0.0")
			s.publish(first)
			s.publish(s.news(first, ci.Check{Name: "test"}))
			item := s.update("2.0.1")
			var before github.PullRequest
			s.server.Refuse = func(r *http.Request) bool {
				if r.URL.Path == "/graphql" { // which makes the commit
					act(s)
					before = *s.server.Pulls[0]
				}
				return false
			}
			got := s.publish(item)
			s.want(got, StatusSkipped, "someone else has worked on the pull request")
			if got.Open != nil || got.ChecksFail || got.Closed != (name == "closes") { // the next run would say the same
				t.Errorf("result = %+v", got)
			}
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
	for i := range 8 {
		// The third write is the text. Then a bad version becomes a draft, and the
		// branch moves. A good version is ready after the branch has moved.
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
			s.publish(item)
			s.wantVersion("2.0.2")
			if s.server.Pulls[0].Draft {
				t.Error("a good version is still a draft")
			}
			s.want(s.publish(item), StatusUnchanged, "")
			if len(s.server.Pulls) != 1 || len(s.server.Branches) != 1 {
				t.Errorf("%d pull requests, branches = %v", len(s.server.Pulls), s.server.Branches)
			}
		})
	}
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

// The branch still has the version that breaks the tests.
func TestARefusedGoodVersionStaysADraft(t *testing.T) {
	t.Parallel()
	s := newScenario(t)
	item := s.update("2.0.0")
	item.Tests.After = bundle.TestsFailed
	s.publish(item)
	before := *s.server.Pulls[0]
	s.server.Refuse = func(r *http.Request) bool {
		return r.Method == http.MethodPatch && strings.HasSuffix(r.URL.Path, "/heads/mendwire/npm/acme-next")
	}
	s.want(s.publish(s.update("2.0.1")), StatusFailed, "403")
	if after := *s.server.Pulls[0]; after != before {
		t.Errorf("before: %+v\nafter: %+v", before, after)
	}
}

// The text of the last version is gone when an update stops, also when a later
// run wants that version again.
func TestTheLastVersionGetsItsTextBack(t *testing.T) {
	t.Parallel()
	s := newScenario(t)
	s.publish(s.update("2.0.0"))
	s.stopAt(s.update("2.0.1"), 4, false) // the text is new, and the branch is not
	s.want(s.publish(s.update("2.0.0")), StatusUpdated, "")
	s.wantVersion("2.0.0")
}

// GitHub can move the branch although its answer is an error. The new text has
// to stay then, or the next run would see somebody else's commit.
func TestALostAnswerKeepsTheNewText(t *testing.T) {
	t.Parallel()
	s := newScenario(t)
	s.publish(s.update("2.0.0"))
	target, err := url.Parse(s.server.URL())
	if err != nil {
		t.Fatal(err)
	}
	lossy := httputil.NewSingleHostReverseProxy(target)
	lossy.ModifyResponse = func(r *http.Response) error {
		if r.Request.Method == http.MethodPatch && strings.HasSuffix(r.Request.URL.Path, "/heads/mendwire/npm/acme-next") {
			r.StatusCode = http.StatusBadGateway
			r.Header.Set("Retry-After", "0")
		}
		return nil
	}
	server := httptest.NewServer(lossy)
	t.Cleanup(server.Close)
	direct := s.publisher.GitHub
	s.publisher.GitHub = github.New(httpx.New("test"), server.URL, githubtest.Token)
	s.want(s.publish(s.update("2.0.1")), StatusFailed, "502")
	s.publisher.GitHub = direct
	s.want(s.publish(s.update("2.0.1")), StatusUnchanged, "")
	s.wantVersion("2.0.1")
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
