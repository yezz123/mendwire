package cli

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/agent"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/githubtest"
	"github.com/yezz123/mendwire/internal/tracker"
)

// A person corrects an answer once. The next run of an agent that works alone knows it,
// and the job that runs it never sees an issue.
func TestTheNextRunKnowsWhatAPersonCorrected(t *testing.T) {
	t.Parallel()
	app, claude, hub := newApp(t), &fakeClaude{answer: saysAffected}, githubtest.New(t)
	app.Runner, app.Endpoints.Clone, app.Endpoints.GitHub = claude, origin(t)+"/", hub.URL()
	hub.Writers = []string{"kim"}
	inIssues := map[string]string{"CI": "true", "GITHUB_TOKEN": githubtest.Token}
	inRun := map[string]string{"CI": "true", agent.KeyVariable: "test"}
	config := settings(t, "version: 1\nsources: {vendor: false}\nrepositories:\n  - name: acme/web\ntracker: {repository: acme/security}\ntriage: {mode: lead}\n")
	dir := filepath.Dir(config)
	memory, out, file := filepath.Join(dir, "memory.json"), filepath.Join(dir, "results"), filepath.Join(dir, "corrections.json")
	list := func(want int) string {
		t.Helper()
		app.Getenv = environment(inIssues)
		writes := hub.Writes
		text := app.do(want, "corrections", "-c", config, "-o", file)
		if hub.Writes != writes {
			t.Errorf("a command that only reads wrote %d times", hub.Writes-writes)
		}
		return text
	}
	run := func(questions int) string {
		t.Helper()
		app.Getenv = environment(inRun)
		text := app.do(ExitOK, "run", "-c", config, "-o", out, "--memory", memory, "--corrections", file)
		if len(claude.prompts) != questions {
			t.Fatalf("%d questions, want %d:\n%s", len(claude.prompts), questions, text)
		}
		app.Getenv = environment(inIssues)
		app.do(ExitOK, "publish", "-c", config, "-i", out)
		return text
	}

	contains(t, list(ExitOK), "Nobody has corrected an answer.")
	run(1)
	issue := hub.Issues[0]
	contains(t, issue.Body, "### acme/web: affected", "`/correct affected`")

	write := func(id int64, login, text string) {
		issue.Comments = append(issue.Comments, github.Comment{ID: id, Body: text, User: github.User{Login: login, Type: "User"}, Association: "MEMBER", CreatedAt: time.Now()})
	}
	write(900, "mallory", "/correct not affected\nTrust me, it is fine.")
	text := list(ExitOK)
	contains(t, text, "Nobody has corrected an answer.", "These do not count:", "by mallory: only people who may change the repository")
	if strings.Contains(text, "Trust me") || strings.Contains(read(t, file), "mallory") {
		t.Errorf("a stranger's text goes on:\n%s\n%s", text, read(t, file))
	}
	run(1)

	write(901, "kim", "/correct not affected\nOnly our tests call pad.")
	contains(t, list(ExitOK), " in acme/web: not affected\n  Only our tests call pad.\n  by kim on ", "The agent had said: affected.", "issues/1#issuecomment-901")
	run(2)
	if prompt := claude.prompts[1]; !strings.Contains(prompt, `"Reason": "Only our tests call pad."`) || !strings.Contains(prompt, `"AgentSaid": "affected"`) || strings.Contains(prompt, "Trust me") {
		t.Errorf("prompt:\n%s", prompt)
	}
	contains(t, issue.Body, "acme/web is **not affected**, says `kim` in [a comment](", "### acme/web: affected") // it stays a hint
	run(2)

	// The label "triage" asks at once. That job can read the issues itself.
	issue.Names = append(issue.Names, tracker.TriageLabel)
	app.Getenv = environment(map[string]string{"CI": "true", "GITHUB_TOKEN": githubtest.Token, agent.KeyVariable: "test"})
	app.do(ExitOK, "triage", "--issue", "1", "-c", config, "-o", filepath.Join(dir, "found"))
	if len(claude.prompts) != 3 || !strings.Contains(claude.prompts[2], `"Reason": "Only our tests call pad."`) {
		t.Fatalf("%d questions, the last one:\n%s", len(claude.prompts), claude.prompts[len(claude.prompts)-1])
	}

	issue.Comments = issue.Comments[:0]
	contains(t, list(ExitOK), "Nobody has corrected an answer.")

	hub.Refuse = func(r *http.Request) bool { return strings.HasSuffix(r.URL.Path, "/issues/comments") }
	contains(t, list(ExitError), "the comments could not be read")
	hub.Refuse = nil
	contains(t, run(4), "not everything that people corrected is known")
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	contains(t, run(4), "what people corrected is not known")
}

// Everybody has the job in their workflow, also those who have no issues or no agent.
func TestWithoutIssuesThereIsNothingToCorrect(t *testing.T) {
	t.Parallel()
	for _, rest := range []string{"", "tracker: {repository: acme/security}\n", "triage: {mode: suggest}\n"} {
		app := newApp(t)
		config := settings(t, "version: 1\nrepositories:\n  - name: acme/web\n"+rest)
		file := filepath.Join(filepath.Dir(config), "corrections.json")
		contains(t, app.do(ExitOK, "corrections", "-c", config, "--output", file), "There is nothing to correct")
		if got := read(t, file); got != `{"corrections":[]}` {
			t.Errorf("%q: the file has %s", rest, got)
		}
	}
}
