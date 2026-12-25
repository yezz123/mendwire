package publish

import (
	"net/http"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/ci"
	"github.com/yezz123/mendwire/internal/gittest"
	"github.com/yezz123/mendwire/internal/marker"
	"github.com/yezz123/mendwire/internal/proposal"
)

func (s *scenario) news(item bundle.Fix, failed ...ci.Check) bundle.Fix {
	return bundle.Fix{Plan: item.Plan, Skipped: "open", Checks: &bundle.Checks{Commit: s.server.Pulls[0].Head.SHA, Failed: failed}}
}

func TestFailingChecksAreToldOnce(t *testing.T) {
	t.Parallel()
	for _, noDrafts := range []bool{false, true} {
		s := newScenario(t)
		item := s.update("2.0.0")
		s.want(s.publish(item), StatusCreated, "")
		s.server.NoDrafts = noDrafts
		pull := s.server.Pulls[0]
		pull.Body += "A reviewer's note.\n"
		text := func() string { return strings.TrimSpace(marker.Strip(pull.Body)) }
		before := text()
		failing := ci.Check{Name: "test @octocat", URL: "https://github.com/acme/web/job/1"}

		again := item // the run made the same change once more
		again.Checks = s.news(item, failing).Checks
		for _, news := range []bundle.Fix{s.news(item, failing), again, item} {
			if got := s.publish(news); got.Status != StatusUnchanged || !got.ChecksFail {
				t.Errorf("result = %+v", got)
			}
		}
		comments := s.server.PullComments[1]
		if len(comments) != 1 || !strings.Contains(comments[0].Body, "](https://github.com/acme/web/job/1)") || strings.Contains(comments[0].Body, "@octocat") {
			t.Fatalf("comments = %+v", comments)
		}
		if pull.Draft == noDrafts || strings.Contains(comments[0].Body, "this is a draft") == noDrafts || text() != before {
			t.Errorf("draft = %v, comment: %s", pull.Draft, comments[0].Body)
		}

		if got := s.publish(s.news(item)); got.ChecksFail || pull.Draft || len(s.server.PullComments[1]) != 2 {
			t.Errorf("after the checks pass: %+v, draft = %v, comments = %+v", got, pull.Draft, s.server.PullComments[1])
		}
		if strings.Count(pull.Body, "A reviewer's note.") != 1 {
			t.Errorf("the note is gone:\n%s", pull.Body)
		}
	}
}

// Such a draft does not end when the checks pass, so no comment may promise it.
func TestADraftForAnotherReasonStays(t *testing.T) {
	t.Parallel()
	for name, broken := range map[string]bool{"a person made it": false, "the tests fail": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newScenario(t)
			item := s.update("2.0.0")
			if broken {
				item.Tests.After = bundle.TestsFailed
			}
			s.publish(item)
			s.server.Pulls[0].Draft = true
			s.publish(s.news(item, ci.Check{Name: "test"}))
			s.publish(s.news(item))
			comments := s.server.PullComments[1]
			if len(comments) != 2 || strings.Contains(comments[0].Body, "draft") || !s.server.Pulls[0].Draft {
				t.Errorf("draft = %t, comments = %+v", s.server.Pulls[0].Draft, comments)
			}
		})
	}
}

// Then there is nothing to change on GitHub, and a later draft is not Mendwire's.
func TestAPersonCanEndADraft(t *testing.T) {
	t.Parallel()
	s := newScenario(t)
	item := s.update("2.0.0")
	s.publish(item)
	s.publish(s.news(item, ci.Check{Name: "test"}))
	pull := s.server.Pulls[0]
	pull.Draft = false
	s.server.Refuse = func(r *http.Request) bool { return r.URL.Path == "/graphql" }
	s.publish(s.news(item))
	s.server.Refuse = nil
	pull.Draft = true
	if s.publish(s.update("2.0.1")); !pull.Draft {
		t.Error("the draft of a person has ended")
	}
}

// If the record said that people know, no later run would tell them.
func TestACommentThatFailsIsWrittenLater(t *testing.T) {
	t.Parallel()
	s := newScenario(t)
	item := s.update("2.0.0")
	s.publish(item)
	news := s.news(item, ci.Check{Name: "test"})
	s.server.Refuse = func(r *http.Request) bool { return strings.HasSuffix(r.URL.Path, "/comments") }
	s.want(s.publish(news), StatusFailed, "403")
	s.server.Refuse = nil
	if got := s.publish(news); got.Status != StatusUnchanged || !got.ChecksFail || len(s.server.PullComments[1]) != 1 {
		t.Errorf("result = %+v, comments = %+v", got, s.server.PullComments[1])
	}
}

func TestOnlyAnAgentThatRanTriedARepair(t *testing.T) {
	t.Parallel()
	for attempts, want := range []bool{false, true} {
		s := newScenario(t)
		item := s.update("2.0.0")
		s.publish(item)
		news := s.news(item, ci.Check{Name: "test"})
		news.Agent = &bundle.Agent{Attempts: attempts, Error: "the model cannot be used now"}
		s.publish(news)
		if comments := s.server.PullComments[1]; len(comments) != 1 || strings.Contains(comments[0].Body, "An agent tried to repair it") != want {
			t.Errorf("after %d attempts: comments = %+v", attempts, comments)
		}
	}
}

func TestOldNewsAboutChecksIsDropped(t *testing.T) {
	t.Parallel()
	s := newScenario(t)
	item := s.update("2.0.0")
	s.publish(item)
	news := s.news(item, ci.Check{Name: "test"})
	news.Checks.Commit = strings.Repeat("9", 40)
	if got := s.publish(news); got.ChecksFail || len(s.server.PullComments) != 0 {
		t.Errorf("result = %+v, comments = %v", got, s.server.PullComments)
	}
}

func TestARepairIsANewVersion(t *testing.T) {
	t.Parallel()
	s := newScenario(t)
	first := s.update("2.0.0")
	s.publish(first)
	failing := ci.Check{Name: "test", URL: "https://github.com/acme/web/job/1"}
	s.publish(s.news(first, failing)) // the agent was off
	pull := s.server.Pulls[0]
	if !pull.Draft {
		t.Fatal("not a draft")
	}

	repaired := s.update("2.0.0")
	s.change(func(dir string) { gittest.Write(t, dir, "package.json", `{"next":"2.0.0","mode":"new"}`+"\n") })
	repaired.Agent = &bundle.Agent{Summary: "Moved to the new mode."}
	repaired.Checks = s.news(first, failing).Checks
	head := pull.Head.SHA
	s.want(s.publish(repaired), StatusUpdated, "")

	var record proposal.Record
	if !marker.Read(pull.Body, &record) || record.Repairs != 1 || record.Told != "" || record.Base == "" || record.Head == head || pull.Draft {
		t.Errorf("record = %+v, draft = %v", record, pull.Draft)
	}
	if comments := s.server.PullComments[1]; len(comments) != 2 || !strings.Contains(comments[1].Body, "> Moved to the new mode.") {
		t.Errorf("comments = %+v", comments)
	}

	s.change(func(dir string) { gittest.Write(t, dir, "package.json", `{"next":"2.0.0","mode":"newer"}`+"\n") })
	repaired.Checks = s.news(first, failing).Checks
	s.want(s.publish(repaired), StatusUpdated, "")
	if marker.Read(pull.Body, &record); record.Repairs != 2 {
		t.Errorf("record = %+v", record)
	}
	s.want(s.publish(s.update("2.0.1")), StatusUpdated, "") // a newer fix starts to count again
	record = proposal.Record{}
	if marker.Read(pull.Body, &record); record.Repairs != 0 {
		t.Errorf("record = %+v", record)
	}
}

// Mendwire must not forget that a draft is its own. The next run has to end it.
func TestAFailedRequestDoesNotKeepADraft(t *testing.T) {
	t.Parallel()
	// refuse stops one of the next requests, counted from 1.
	refuse := func(s *scenario, method, path string, number int) {
		s.server.Refuse = func(r *http.Request) bool {
			if r.Method == method && strings.HasSuffix(r.URL.Path, path) {
				number--
				return number == 0
			}
			return false
		}
	}
	for name, stop := range map[string]func(*scenario) (next bundle.Fix){
		"a good version": func(s *scenario) bundle.Fix {
			item := s.update("2.0.0")
			item.Tests.After = bundle.TestsFailed
			s.publish(item)
			refuse(s, http.MethodPost, "/graphql", 2) // the first one makes the commit
			item = s.update("2.0.1")
			s.publish(item)
			return item
		},
		"the checks fail": func(s *scenario) bundle.Fix {
			item := s.update("2.0.0")
			s.publish(item)
			refuse(s, http.MethodPost, "/comments", 1)
			s.publish(s.news(item, ci.Check{Name: "test"}))
			return bundle.Fix{Plan: item.Plan, Skipped: "open"} // somebody runs them again
		},
		"the checks pass": func(s *scenario) bundle.Fix {
			item := s.update("2.0.0")
			s.publish(item)
			s.publish(s.news(item, ci.Check{Name: "test"}))
			refuse(s, http.MethodPost, "/graphql", 1)
			s.publish(s.news(item))
			return bundle.Fix{Plan: item.Plan, Skipped: "open"}
		},
		"a refused version": func(s *scenario) bundle.Fix {
			s.publish(s.update("2.0.0"))
			item := s.update("2.0.1")
			item.Tests.After = bundle.TestsFailed
			graphQL := 0
			s.server.Refuse = func(r *http.Request) bool {
				if r.URL.Path == "/graphql" { // the commit, the draft, and its end
					graphQL++
				}
				return r.URL.Path == "/graphql" && graphQL == 3 || r.Method == http.MethodPatch && strings.HasSuffix(r.URL.Path, "/acme-next") && graphQL == 2
			}
			s.want(s.publish(item), StatusFailed, "403")
			return s.update("2.0.2")
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newScenario(t)
			next := stop(s)
			if !s.server.Pulls[0].Draft {
				t.Fatal("nothing was refused")
			}
			s.publish(next)
			if s.server.Pulls[0].Draft {
				t.Error("still a draft after the next run")
			}
			s.server.Pulls[0].Draft = true // by a person
			s.publish(s.update("2.0.3"))
			if !s.server.Pulls[0].Draft {
				t.Error("the draft of a person has ended")
			}
		})
	}
}
