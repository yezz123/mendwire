package publish

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/triage"
)

// In a public repository, the answer would tell attackers where to look.
func TestAnswersOnlyAppearInPrivateRepositories(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		private, unknown bool
		mode             config.TriageMode
		want             bool
	}{
		"private":              {true, false, config.TriageSuggest, true},
		"public":               {false, false, config.TriageLead, false},
		"private, watch only":  {true, false, config.TriageWatch, false},
		"GitHub does not tell": {true, true, config.TriageSuggest, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newScenario(t)
			s.server.Private, s.publisher.Config.Triage.Mode = tt.private, tt.mode
			s.server.Refuse = func(r *http.Request) bool { return tt.unknown && r.URL.Path == "/repos/acme/web" }
			item := s.update("2.0.0")
			finding := &item.Outcome.Resolved[0]
			finding.Advisory.Exploited = &model.Exploited{Added: "2026-09-02"}
			answers := triage.Result{Answers: []triage.Answer{{
				Vulnerability: finding.Advisory.ID, Ecosystem: finding.Component.Ecosystem, Package: finding.Component.Name,
				Verdict: triage.Affected, Reason: "The login page is open.", Proof: []triage.Proof{{File: "login.js", Line: 1}},
			}}}
			run := bundle.Bundle{Repositories: []bundle.Repository{{Name: "acme/web", Fixes: []bundle.Fix{item}, Triage: answers}}}
			if _, err := s.publisher.Publish(context.Background(), s.dir, run); err != nil {
				t.Fatal(err)
			}
			text := s.server.Pulls[0].Body
			if got := strings.Contains(text, "The login page is open."); got != tt.want {
				t.Errorf("shows the answer: %v, want %v\n%s", got, tt.want, text)
			}
			if !strings.Contains(text, "(attackers use it)") {
				t.Errorf("a public fact is missing:\n%s", text)
			}
		})
	}
}
