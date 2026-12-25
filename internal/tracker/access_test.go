package tracker

import (
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/scanner"
	"github.com/yezz123/mendwire/internal/triage"
)

// explored is a run in which the agents found a missing check in some files, and nobody
// has read the others.
func explored(unread []string, missing ...string) bundle.Bundle {
	access := &triage.Explored{Unread: unread}
	for _, file := range missing {
		access.Entries = append(access.Entries, triage.Entry{File: file, Line: 3, Text: "router.get(show)", Name: "GET /" + file, Who: "the customer"})
		access.Judgements = append(access.Judgements, triage.Judgement{
			Rule: triage.MissingCheck, File: file, Line: 3, Verdict: triage.Real, Reason: "Everybody can read it.",
			Proof:  []triage.Proof{{File: file, Line: 4, Text: "find(id)"}, {File: "store.js", Line: 2, Text: "SELECT"}},
			Second: &triage.Second{Verdict: triage.Verdict(triage.Real)},
		})
	}
	found := scanner.Weaknesses{Found: access.Mistakes()}
	if access.Complete() {
		found.Checked = []string{scanner.Access}
	}
	return bundle.Bundle{Repositories: []bundle.Repository{{Name: "acme/web", Commit: strings.Repeat("a", 40), Weaknesses: found, Access: access}}}
}

func withAccessChecks(tracker *Tracker) {
	tracker.Config.AccessChecks.Enabled, tracker.Config.Triage.Mode = true, config.TriageSuggest
}

func TestAMissingAccessCheckGetsAnIssue(t *testing.T) {
	t.Parallel()
	tracker, server, _ := newTracker(t)
	withAccessChecks(tracker)
	if got := sync(t, tracker, explored([]string{"b.js"}, "a.js")); got.Created != 1 {
		t.Fatalf("summary = %+v", got)
	}
	issue := server.Issues[0]
	requireText(t, issue.Body, "**Priority: high.** Due on", "In the code of acme/web, somebody can use 1 place who should not.",
		"| a check is missing | GET /a.js in [a.js:3](", "/blob/"+strings.Repeat("a", 40)+"/store.js#L2)", "A second agent looked too",
		"Nobody has read these files to look for such places:\n\n- `b.js`", "Is every place in a file fine, also one that somebody adds later?", "- id: \"access/missing-check\"", "Found by AI agents.")
	if !strings.HasPrefix(issue.Title, "Missing access checks in acme/web (high)") {
		t.Errorf("title = %q", issue.Title)
	}

	// Nobody has looked at the file again, so nobody knows whether it is repaired.
	if sync(t, tracker, explored([]string{"."})); issue.State != "open" {
		t.Fatal("the issue is closed, although nobody has looked")
	}
	requireText(t, issue.Body, "An earlier run found one in these files, and nobody has finished looking at them again: [a.js](", "- `a.js`"[:2]+"all of the code")
	sync(t, tracker, explored([]string{"a.js"}, "c.js"))
	requireText(t, issue.Body, "somebody can use 2 places who should not", "GET /c.js", "looking at them again: [a.js](")

	// Somebody has looked at that file, and only another one is left.
	sync(t, tracker, explored([]string{"b.js"}, "c.js"))
	if requireText(t, issue.Body, "somebody can use 1 place who should not"); strings.Contains(issue.Body, "[a.js]") {
		t.Errorf("the repaired one is still there:\n%s", issue.Body)
	}
	if sync(t, tracker, explored([]string{"b.js"})); issue.State != "closed" {
		t.Error("the mistake is repaired, and the issue is still open")
	}
}

// The results come from a job that runs the code of strangers. Only the configuration can
// say whether such an issue is wanted.
func TestOnlyTheConfigurationTurnsOnIssuesAboutAccess(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(*Tracker){
		"off":        func(tracker *Tracker) { tracker.Config.AccessChecks.Enabled = false },
		"only watch": func(tracker *Tracker) { tracker.Config.Triage.Mode = config.TriageWatch },
	} {
		tracker, server, _ := newTracker(t)
		withAccessChecks(tracker)
		change(tracker)
		if sync(t, tracker, explored(nil, "a.js")); len(server.Issues) > 0 {
			t.Errorf("%s: %s", name, server.Issues[0].Body)
		}
	}
	tracker, server, _ := newTracker(t)
	withAccessChecks(tracker)
	server.Private = false
	if _, err := tracker.Sync(t.Context(), explored(nil, "a.js"), nil); err == nil || len(server.Issues) > 0 {
		t.Errorf("a public repository got %d issues: %v", len(server.Issues), err)
	}
}

func TestManyMissingChecksFitIntoOneIssue(t *testing.T) {
	t.Parallel()
	tracker, server, _ := newTracker(t)
	withAccessChecks(tracker)
	long := strings.Repeat("a folder @ (1)/", 14)
	var missing, unread []string
	for i := range 300 {
		missing = append(missing, long+strings.Repeat("b", i%200+1)+strings.Repeat("c", i/200)+".js")
		unread = append(unread, long+strings.Repeat("d", i%200+1)+strings.Repeat("e", i/200)+".js")
	}
	if got := sync(t, tracker, explored(unread, missing...)); got.Created != 1 || len(server.Issues[0].Body) > maxIssue {
		t.Fatalf("summary = %+v with %d characters", got, len(server.Issues[0].Body))
	}
	requireText(t, server.Issues[0].Body, "somebody can use 300 places who should not", "more answers.", "- and 290 more")
}
