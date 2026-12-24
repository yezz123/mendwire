package publish

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/fix"
	"github.com/yezz123/mendwire/internal/gittest"
	"github.com/yezz123/mendwire/internal/triage"
)

func (s *scenario) workaround() bundle.Bundle {
	item := s.update("2.0.0")
	s.change(func(dir string) { gittest.Write(s.t, dir, "app.js", "// Temporary workaround for CVE-2026-1.\n") })
	findings := item.Plan.Findings
	findings[0].FixedVersion = ""
	item.Plan = fix.Plan{Kind: item.Plan.Kind, Ecosystem: item.Plan.Ecosystem, Name: item.Plan.Name, Findings: findings, Workaround: true}
	item.Outcome = fix.Outcome{Status: fix.StatusWorkaround, Remaining: findings}
	item.Agent = &bundle.Agent{Model: "llmgateway/m", Attempts: 1, Summary: "Added a check."}
	return bundle.Bundle{Repositories: []bundle.Repository{{
		Name: "acme/web", Fixes: []bundle.Fix{item},
		Triage: triage.Result{Answers: []triage.Answer{{Vulnerability: "CVE-2026-1", Ecosystem: "npm", Package: "@acme/next", Verdict: triage.Affected, Reason: "The login page is open."}}},
	}}}
}

func TestWorkaroundPullRequest(t *testing.T) {
	t.Parallel()
	s := newScenario(t)
	s.publisher.Config.Triage.Mode = config.TriageLead
	publish := func(patch string) Result {
		t.Helper()
		run := s.workaround()
		run.Repositories[0].Fixes[0].Patch = patch
		results, err := s.publisher.Publish(context.Background(), s.dir, run)
		if err != nil {
			t.Fatal(err)
		}
		return results[0]
	}
	result := publish(patchFile)
	s.want(result, StatusCreated, "")
	pull := s.server.Pulls[0]
	if pull.Title != "[mendwire] Temporary workaround for CVE-2026-1 in @acme/next" || !pull.Draft || pull.Head.Ref != "mendwire/workaround/acme-next/cve-2026-1" || result.Workaround != "CVE-2026-1" {
		t.Errorf("pull request = %+v, result = %+v", pull, result)
	}
	for _, want := range []string{"temporary workaround, not a fix", "issue stays open until the real update", "Then close this pull request, or remove the change if it is merged", "Tests pass", "written by the AI model `llmgateway/m`", "The login page is open.", "Added a check."} {
		if !strings.Contains(pull.Body, want) {
			t.Errorf("missing %q in:\n%s", want, pull.Body)
		}
	}
	if message := s.server.Commits[pull.Head.SHA].Message; !strings.HasPrefix(message, "Work around CVE-2026-1 in @acme/next") {
		t.Errorf("message = %q", message)
	}
	s.want(publish(patchFile), StatusUnchanged, "")
	pull.State = "closed" // nobody wants it
	if got := publish(""); got.Status != StatusSkipped || got.URL != pull.URL || !got.Closed {
		t.Errorf("a closed workaround: %+v", got)
	}
	// Merged workarounds do not come back, although the scan still reports the
	// vulnerability.
	merged := time.Now()
	pull.MergedAt = &merged
	result = publish(patchFile)
	s.want(result, StatusSkipped, "in the project already")
	pull.Body = strings.Replace(pull.Body, `"plan":"`, `"plan":"0`, 1) // it was for fewer files, but it is still there
	if older := publish(""); result.URL != pull.URL || result.Closed || older.Closed {
		t.Errorf("a merged workaround: %+v, and for an older plan: %+v", result, older)
	}
}

func TestWorkaroundsForPublicRepositoriesStayPrivate(t *testing.T) {
	t.Parallel()
	const comment = "// Temporary workaround for CVE-2026-1.\n"
	for name, tt := range map[string]struct {
		tracker, code string
		reason        string
		shown         bool
	}{
		"the issue has it":  {"acme/security", comment, "the repository is public, so the workaround is only in the tracking issue", true},
		"it is too long":    {"acme/security", strings.Repeat(comment, 300), "the repository is public, and the workaround is too long for the tracking issue, so it is only in the results of the run", false},
		"there is no issue": {"", comment, "the repository is public, so the workaround is only in the results of the run", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newScenario(t)
			s.server.Private, s.publisher.Config.Tracker.Repository = false, tt.tracker
			run := s.workaround()
			s.change(func(dir string) { gittest.Write(t, dir, "app.js", tt.code) })
			results, err := s.publisher.Publish(context.Background(), s.dir, run)
			if err != nil {
				t.Fatal(err)
			}
			got := results[0]
			if got.Status != StatusSkipped || got.Reason != tt.reason || strings.Contains(got.Change, "+"+comment) != tt.shown {
				t.Errorf("result = %+v", got)
			}
			if s.server.Writes != 0 {
				t.Errorf("%d writes", s.server.Writes)
			}
		})
	}
}
