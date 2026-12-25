package publish

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/ci"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/gittest"
	"github.com/yezz123/mendwire/internal/marker"
	"github.com/yezz123/mendwire/internal/proposal"
)

// newReview is a scenario with an open pull request of Mendwire, whose branch exists in
// the project. The user "writer" may change the code.
func newReview(t *testing.T) (*scenario, bundle.Fix) {
	t.Helper()
	s := newScenario(t)
	s.publisher.Config.Agent.Enabled = true
	s.server.Writers = []string{"writer"}
	item := s.update("2.0.0")
	s.want(s.publish(item), StatusCreated, "")
	pull := s.server.Pulls[0]
	gittest.Git(t, s.origin, "switch", "--quiet", "--create", pull.Head.Ref)
	s.onBranch("package.json", `{"next":"2.0.0"}`+"\n")
	record := s.record()
	record.Head = pull.Head.SHA
	s.save(record)
	return s, item
}

// onBranch pushes a commit to the branch of the pull request.
func (s *scenario) onBranch(name, text string) {
	s.t.Helper()
	gittest.Write(s.t, s.origin, name, text)
	pull := s.server.Pulls[0]
	pull.Head.SHA = gittest.Commit(s.t, s.origin)
	s.server.Branches[pull.Head.Ref] = pull.Head.SHA
}

func (s *scenario) record() proposal.Record {
	s.t.Helper()
	var record proposal.Record
	if !marker.Read(s.server.Pulls[0].Body, &record) {
		s.t.Fatal("the pull request has no record")
	}
	return record
}

func (s *scenario) save(record proposal.Record) {
	s.t.Helper()
	pull := s.server.Pulls[0]
	text, err := marker.Append("Text", record)
	if err != nil {
		s.t.Fatal(err)
	}
	pull.Body = text
}

// answered is what a run returns after the agent worked on some wishes: a new file, or
// only an answer.
func (s *scenario) answered(item bundle.Fix, code string, asks ...int64) bundle.Fix {
	s.t.Helper()
	item.Patch, item.Outcome.Status, item.Skipped = "", "", "the agent answered"
	item.Tests = bundle.Tests{Before: bundle.TestsPassed, After: bundle.TestsSkipped}
	item.Agent = &bundle.Agent{Model: "llmgateway/some-model", Attempts: 1}
	item.Review = &bundle.Review{Commit: s.server.Pulls[0].Head.SHA, Answer: "The page @octocat [asks](https://evil.test) for uses it."}
	for _, ask := range asks {
		item.Review.Asks = append(item.Review.Asks, "comment-"+strconv.FormatInt(ask, 10))
	}
	if code != "" {
		s.change(func(dir string) { gittest.Write(s.t, dir, "page.js", code) }) // the origin is on the branch
		item.Review.Patch, item.Tests.After = patchFile, bundle.TestsPassed
	}
	return item
}

func (s *scenario) lastComment() string {
	comments := s.server.PullComments[1]
	return comments[len(comments)-1].Body
}

func TestAnAnswerIsANewCommit(t *testing.T) {
	t.Parallel()
	s, item := newReview(t)
	pull := s.server.Pulls[0]
	ask, first := s.server.Say(1, "writer", "/change the page needs it, too"), pull.Head.SHA
	result := s.publish(s.answered(item, "next(2)\n", ask.ID))
	s.want(result, StatusUpdated, "answered a review")

	commit := s.server.Commits[pull.Head.SHA]
	if commit.Parent != first || len(commit.Files) != 1 || commit.Files["page.js"] != "next(2)\n" || !strings.HasPrefix(commit.Message, "Change the update of @acme/next after a review") {
		t.Errorf("commit = %+v", commit)
	}
	record := s.record()
	if record.Head != pull.Head.SHA || record.Rounds != 1 || !slices.Equal(record.Answered, []string{"comment-1"}) || record.Last != nil && record.Last.Head != first {
		t.Errorf("record = %+v", record)
	}
	text := s.lastComment()
	for _, want := range []string{reviewAnswer + " [comment 1](" + ask.URL + ").", "It added a commit", "The tests pass.", "Nobody has reviewed the commit yet", "round 1 of 3"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
	if strings.Contains(text, "@octocat") || strings.Contains(text, "](https://evil.test)") {
		t.Errorf("the words of the model are not escaped:\n%s", text)
	}
	if len(s.server.Branches) != 1 {
		t.Errorf("branches left behind: %v", s.server.Branches)
	}

	// The same results again, or a run that saw nothing new, change nothing.
	head := pull.Head.SHA
	s.want(s.publish(s.answered(item, "next(3)\n", ask.ID)), StatusSkipped, "nobody who may change the code asks for this")
	s.want(s.publish(bundle.Fix{Plan: item.Plan, Skipped: "a pull request is open"}), StatusUnchanged, "")
	if pull.Head.SHA != head || len(s.server.PullComments[1]) != 2 {
		t.Errorf("the pull request changed: %+v", pull)
	}
}

func TestAnAnswerCanBeOnlyAComment(t *testing.T) {
	t.Parallel()
	for name, problem := range map[string]string{"an answer": "", "a refused change": "the tests of the project fail with the change"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, item := newReview(t)
			ask, head := s.server.Say(1, "writer", "/change why?"), s.server.Pulls[0].Head.SHA
			answered := s.answered(item, "", ask.ID)
			want := "This is its answer:\n\n> The page"
			if problem != "" {
				answered.Review.Answer, answered.Review.Problem, want = "", problem, "Its change was thrown away: "+problem+"."
			}
			s.want(s.publish(answered), StatusUnchanged, "without a change")
			if record := s.record(); record.Rounds != 1 || record.Head != head || s.server.Pulls[0].Head.SHA != head {
				t.Errorf("record = %+v", record)
			}
			if text := s.lastComment(); !strings.Contains(text, want) || !strings.Contains(text, "It changed nothing") {
				t.Errorf("comment:\n%s", text)
			}
		})
	}
}

// The run has executed code of the project, so its results can claim anything.
func TestPublishAsksGitHubWhoAsked(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		prepare func(s *scenario, item *bundle.Fix)
		status  Status
		want    string
	}{
		"nobody asked":     {func(*scenario, *bundle.Fix) {}, StatusSkipped, "nobody who may change the code asks for this"},
		"a stranger asked": {func(s *scenario, _ *bundle.Fix) { s.server.Say(1, "stranger", "/change x") }, StatusSkipped, "nobody who may change the code asks for this"},
		"somebody asked for more": {func(s *scenario, item *bundle.Fix) {
			s.server.Say(1, "writer", "/change x")
			item.Review.Asks = []string{"comment-9"}
		}, StatusSkipped, "nobody who may change the code asks for this"},
		"another version": {func(s *scenario, _ *bundle.Fix) {
			s.server.Say(1, "writer", "/change x")
			s.server.Pulls[0].Head.SHA = "0123456789012345678901234567890123456789"
		}, StatusSkipped, "the pull request has changed since the run"},
		"too many rounds": {func(s *scenario, _ *bundle.Fix) {
			s.server.Say(1, "writer", "/change x")
			record := s.record()
			record.Rounds = 3
			s.save(record)
		}, StatusSkipped, "a person has to do the rest"},
		"answers are turned off": {func(s *scenario, _ *bundle.Fix) {
			s.server.Say(1, "writer", "/change x")
			s.publisher.Config.Agent.ReviewRounds = 0
		}, StatusSkipped, "does not answer reviews here"},
		"it was closed": {func(s *scenario, _ *bundle.Fix) {
			s.server.Say(1, "writer", "/change x")
			s.server.Pulls[0].State = "closed"
		}, StatusSkipped, ""},
		"a protected file": {func(s *scenario, _ *bundle.Fix) {
			s.server.Say(1, "writer", "/change x")
			s.change(func(dir string) { gittest.Write(s.t, dir, ".github/workflows/ci.yml", "on: push\n") })
		}, StatusFailed, ".github/workflows/ci.yml"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, item := newReview(t)
			answered := s.answered(item, "next(2)\n", 1)
			tt.prepare(s, &answered)
			pull, comments := *s.server.Pulls[0], len(s.server.PullComments[1])
			s.want(s.publish(answered), tt.status, tt.want)
			if now := *s.server.Pulls[0]; now.Head.SHA != pull.Head.SHA || now.Body != pull.Body || len(s.server.PullComments[1]) != comments || len(s.server.Branches) != 1 {
				t.Errorf("the pull request changed: %+v, %v", now, s.server.PullComments)
			}
		})
	}
}

// A person has worked on the branch. A new commit goes on top when they ask for it, and
// the pull request stays theirs.
func TestAnAnswerKeepsTheWorkOfAPerson(t *testing.T) {
	t.Parallel()
	s, item := newReview(t)
	head := s.server.Pulls[0].Head.SHA
	s.onBranch("person.txt", "by hand\n")
	pushed := s.server.Pulls[0].Head.SHA
	ask := s.server.Say(1, "writer", "/change the page, too")
	s.want(s.publish(s.answered(item, "next(2)\n", ask.ID)), StatusUpdated, "answered a review")
	if commit := s.server.Commits[s.server.Pulls[0].Head.SHA]; commit.Parent != pushed || len(commit.Files) != 1 {
		t.Errorf("commit = %+v", commit)
	}
	if record := s.record(); record.Head != head || record.Rounds != 1 || len(record.Answered) != 1 {
		t.Errorf("record = %+v", record)
	}
	s.want(s.publish(s.update("2.0.1")), StatusSkipped, "someone else")
}

func TestTheLastAnswerSaysSo(t *testing.T) {
	t.Parallel()
	s, item := newReview(t)
	record := s.record()
	record.Rounds = 2
	s.save(record)
	s.publish(s.answered(item, "", s.server.Say(1, "writer", "/change more").ID))
	if text := s.lastComment(); !strings.Contains(text, "round 3 of 3, so the agent stops here") {
		t.Errorf("comment:\n%s", text)
	}
}

// Each step can fail. No commit of Mendwire may then pass for one of a person, and
// nobody's push gets lost.
func TestAnInterruptedAnswer(t *testing.T) {
	t.Parallel()
	is := func(method, part string) func(*http.Request) bool {
		return func(r *http.Request) bool { return r.Method == method && strings.Contains(r.URL.Path, part) }
	}
	for name, tt := range map[string]struct {
		refuse func(*http.Request) bool
		moved  bool // the branch has the new commit
	}{
		"the record is not saved":     {is(http.MethodPatch, "/pulls/1"), false},
		"the branch does not move":    {is(http.MethodPatch, "/git/refs/heads/mendwire/npm/acme-next"), false},
		"the comment is not written":  {is(http.MethodPost, "/issues/1/comments"), true},
		"the commit cannot be stored": {is(http.MethodPost, "/graphql"), false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, item := newReview(t)
			head := s.server.Pulls[0].Head.SHA
			ask := s.server.Say(1, "writer", "/change the page, too")
			answered := s.answered(item, "next(2)\n", ask.ID)
			s.server.Refuse = tt.refuse
			if result := s.publish(answered); result.Status != StatusFailed {
				t.Errorf("result = %+v", result)
			}
			s.server.Refuse = nil
			if moved := s.server.Pulls[0].Head.SHA != head; moved != tt.moved {
				t.Errorf("the branch moved: %v", moved)
			}
			found, err := proposal.Find(t.Context(), s.publisher.GitHub, "acme/web", item.Plan)
			if err != nil || found.Status != proposal.Open {
				t.Errorf("the pull request is %v, %v", found.Status, err)
			}
			if asks, err := proposal.Asks(t.Context(), s.publisher.GitHub, "acme/web", 1, found.Record); err != nil || (len(asks) == 1) == tt.moved {
				t.Errorf("wishes that wait: %+v, %v", asks, err)
			}
		})
	}
}

// Somebody pushes between the last look and the new commit.
func TestAPushDuringAnAnswerIsKept(t *testing.T) {
	t.Parallel()
	for name, prepare := range map[string]func(*scenario){"Mendwire's own": func(*scenario) {}, "a person's": func(s *scenario) { s.onBranch("person.txt", "x\n") }} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, item := newReview(t)
			prepare(s)
			answered := s.answered(item, "next(2)\n", s.server.Say(1, "writer", "/change the page, too").ID)
			pull := s.server.Pulls[0]
			const pushed = "fedcba9876543210fedcba9876543210fedcba98"
			s.server.Refuse = func(r *http.Request) bool {
				if r.Method == http.MethodPatch && strings.HasSuffix(r.URL.Path, pull.Head.Ref) {
					s.server.Branches[pull.Head.Ref], pull.Head.SHA = pushed, pushed
				}
				return false
			}
			s.want(s.publish(answered), StatusSkipped, "somebody has just pushed")
			if pull.Head.SHA != pushed || s.record().Rounds != 0 || len(s.server.PullComments[1]) != 1 {
				t.Errorf("pull request = %+v, record = %+v", pull, s.record())
			}
		})
	}
}

// Mendwire makes an update anew when there is a newer version. That loses what the
// agent changed after a review, so the next run hears the wish again.
func TestARemakeStartsAgain(t *testing.T) {
	t.Parallel()
	s, item := newReview(t)
	ask := s.server.Say(1, "writer", "/change the page, too")
	s.publish(s.answered(item, "next(2)\n", ask.ID))
	gittest.Git(t, s.origin, "switch", "--quiet", "main")

	repaired := s.update("2.0.0")
	s.change(func(dir string) { gittest.Write(t, dir, "package.json", `{"next":"2.0.0","mode":"new"}`+"\n") })
	repaired.Agent, repaired.Checks = &bundle.Agent{Summary: "Moved."}, s.news(item, ci.Check{Name: "test"}).Checks
	s.want(s.publish(repaired), StatusUpdated, "")
	if record := s.record(); record.Rounds != 1 || len(record.Answered) != 1 {
		t.Errorf("a repair keeps the answers, but the record is %+v", record)
	}

	s.want(s.publish(s.update("2.0.1")), StatusUpdated, "")
	if record := s.record(); record.Rounds != 1 || len(record.Answered) != 0 {
		t.Errorf("record = %+v", record)
	}
	if text := s.server.Pulls[0].Body; !strings.Contains(text, "what the agent changed after reviews is not in it") {
		t.Errorf("the pull request does not say what is lost:\n%s", text)
	}
}

func TestThePullRequestSaysHowToAsk(t *testing.T) {
	t.Parallel()
	for _, enabled := range []bool{true, false} {
		s := newScenario(t)
		s.publisher.Config.Agent.Enabled = enabled
		s.publish(s.update("2.0.0"))
		if got := strings.Contains(s.server.Pulls[0].Body, "begin a comment with `/change`"); got != enabled {
			t.Errorf("with the agent %v, the pull request says it: %v", enabled, got)
		}
	}
}

// Mendwire's own answer is no wish and no reason of a person.
func TestAnAnswerIsNotTheReasonOfAPerson(t *testing.T) {
	t.Parallel()
	s, item := newReview(t)
	s.publish(s.answered(item, "", s.server.Say(1, "writer", "/change more").ID))
	for i := range s.server.PullComments[1] {
		s.server.PullComments[1][i].User = github.User{Login: "writer", Type: "User"} // with the token of a person
		s.server.PullComments[1][i].CreatedAt = time.Now()
	}
	if asks, err := proposal.Asks(t.Context(), s.publisher.GitHub, "acme/web", 1, s.record()); err != nil || len(asks) != 0 {
		t.Errorf("asks = %+v, %v", asks, err)
	}
}
