package tracker

import (
	"context"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/scanner"
)

func files(found ...model.Weakness) bundle.Bundle {
	return bundle.Bundle{Repositories: []bundle.Repository{{
		Name: "acme/web", Commit: strings.Repeat("a", 40), Weaknesses: scanner.Weaknesses{Checked: []string{scanner.Zizmor}, Found: found},
	}}}
}

func unsafe(rule, file string, severity model.Severity) model.Weakness {
	return model.Weakness{Tool: scanner.Zizmor, Rule: rule, Title: "bad", File: file, Line: 3, Severity: severity, URL: "https://docs.zizmor.sh/" + rule}
}

func TestWeaknessIssueLifecycle(t *testing.T) {
	t.Parallel()
	tracker, server, at := newTracker(t)
	low, high := unsafe("artipacked", "a.yml", model.SeverityLow), unsafe("unpinned-uses", "a.yml", model.SeverityHigh)
	if got := sync(t, tracker, files(low)); got != (Summary{}) || len(server.Issues) != 0 {
		t.Fatalf("only a low one: %+v", got)
	}
	if got := sync(t, tracker, files(high, low)); got.Created != 1 {
		t.Fatalf("a high one: %+v", got)
	}
	issue := server.Issues[0]
	issue.Body = strings.ReplaceAll(issue.Body, "\n", "\r\n") // as after an edit in a browser
	requireText(t, issue.Body, "Due on 2026-12-31", "have 2 unsafe settings", "/blob/"+strings.Repeat("a", 40)+"/a.yml#L3", "- id: \"zizmor/unpinned-uses\"")

	later := files(high, low)
	later.Repositories[0].Commit = strings.Repeat("b", 40)
	if got := sync(t, tracker, later); got != (Summary{}) {
		t.Errorf("only the commit changed: %+v", got)
	}
	failed := files()
	failed.Repositories[0].Weaknesses = scanner.Weaknesses{Problems: []string{"zizmor could not run"}}
	if sync(t, tracker, failed); issue.State != "open" {
		t.Error("a tool that failed closed the issue")
	}

	at.now = at.now.AddDate(0, 0, 31)
	if _, text, err := tracker.Digest(context.Background()); err != nil || !strings.Contains(text, "| 2 | **1 day late** |") {
		t.Errorf("%v\n%s", err, text)
	}
	if got := sync(t, tracker, files(low)); got.Closed != 1 || issue.State != "closed" || !strings.Contains(issue.Body, "Found by zizmor") {
		t.Errorf("fixed: %+v, %s", got, issue.State)
	}
	if got := sync(t, tracker, files(low)); got != (Summary{}) {
		t.Errorf("still fixed: %+v", got)
	}
	low.Severity = model.SeverityHigh // nothing new, but it was not urgent before
	if got := sync(t, tracker, files(low)); got.Updated != 1 || issue.State != "open" || !strings.Contains(issue.Body, "Due on 2027-01-31") {
		t.Errorf("came back: %+v\n%s", got, issue.Body)
	}
	if got := sync(t, tracker, files(high)); got.Updated != 1 || issue.State != "open" {
		t.Errorf("another one instead: %+v", got)
	}

	issue.State = "closed" // by a person
	if got := sync(t, tracker, files(high)); got != (Summary{}) || issue.State != "closed" {
		t.Errorf("the issue was opened again: %+v", got)
	}
	if got := sync(t, tracker, files(high, unsafe("unpinned-uses", "b.yml", model.SeverityHigh))); got.Updated != 1 || issue.State != "open" {
		t.Errorf("something new: %+v", got)
	}
}

func TestEachToolHasItsOwnIssue(t *testing.T) {
	t.Parallel()
	tracker, server, at := newTracker(t)
	setting := unsafe("unpinned-uses", "a.yml", model.SeverityHigh)
	sync(t, tracker, files(setting))
	at.now = at.now.AddDate(0, 0, 31)
	both := files(setting, model.Weakness{Tool: scanner.Gitleaks, Rule: "private-key", File: "key.pem", Line: 1, Severity: model.SeverityCritical})
	both.Repositories[0].Weaknesses.Checked = []string{scanner.Gitleaks, scanner.Zizmor}
	if got := sync(t, tracker, both); got != (Summary{Created: 1}) || len(server.Issues) != 2 {
		t.Errorf("summary = %+v with %d issues", got, len(server.Issues))
	}
	_, text, err := tracker.Digest(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	requireText(t, text, "| [Unsafe workflows in acme/web (high)](https://github.test/issues/1) | 1 | **1 day late** |\n"+
		"| [Leaked secrets in acme/web (critical)](https://github.test/issues/2) | 1 | 2027-01-08 |\n")
}
