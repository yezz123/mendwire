package tracker

import (
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/model"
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
