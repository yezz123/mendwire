package cli

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/githubtest"
	"github.com/yezz123/mendwire/internal/gittest"
)

// fakeNPM runs git for real and lets npm always install left-pad 1.0.1.
type fakeNPM struct{ localTools }

func (fakeNPM) Available(string) bool { return true }

func (f fakeNPM) Run(ctx context.Context, command execx.Command) (string, error) {
	if command.Name != "npm" {
		return f.localTools.Run(ctx, command)
	}
	return "", os.WriteFile(filepath.Join(command.Dir, "package-lock.json"), []byte(lockfile("1.0.1")), 0o600)
}

// origin creates acme/web with a vulnerable lockfile and returns the folder
// that holds it, in the layout of a Git host.
func origin(t *testing.T) string {
	t.Helper()
	return repository(t, map[string]string{"package.json": `{"dependencies":{"left-pad":"^1.0.0"}}`, "package-lock.json": lockfile("1.0.0"), "index.js": "require('left-pad')('x', 3)\n"})
}

// repository commits files into acme/web, and returns the base of its address.
func repository(t *testing.T, files map[string]string) string {
	t.Helper()
	base := t.TempDir()
	dir := filepath.Join(base, "acme", "web.git")
	writeFiles(t, dir, files)
	gittest.Init(t, dir)
	return base
}

func TestRunPublishDigest(t *testing.T) {
	t.Parallel()
	app := newApp(t)
	app.Runner = fakeNPM{}
	app.Endpoints.Clone = origin(t) + "/"
	hub := githubtest.New(t)
	config := settings(t, "version: 1\nmode: pull-request\nsources: {vendor: false}\nrepositories:\n  - name: acme/web\n    test: [\"grep -q 1.0.1 package-lock.json\"]\ntracker: {repository: acme/security}\n")
	results := filepath.Join(t.TempDir(), "results")
	reader, writer := environment(map[string]string{readTokenVariable: githubtest.Token}), environment(map[string]string{writeTokenVariable: githubtest.Token})

	contains(t, app.do(ExitOK, "run", "-c", config, "-o", results), "| `left-pad` | `1.0.1` | fixed | passed |")
	contains(t, app.do(ExitError, "publish", "-c", config, "-i", results), "MENDWIRE_WRITE_TOKEN is not set", "no token for the issues")

	app.Getenv = writer
	contains(t, app.do(ExitError, "run", "-c", config, "-o", results), "keep the write token in the publish job")
	app.Endpoints.GitHub = hub.URL()
	app.do(ExitOK, "publish", "-c", config, "-i", results)
	if len(hub.Pulls) != 1 || !strings.Contains(hub.Pulls[0].Body, "Tests pass with this update. They failed without it.") {
		t.Fatalf("pull requests: %+v", hub.Pulls)
	}
	if len(hub.Issues) != 1 || !strings.Contains(hub.Issues[0].Body, hub.Pulls[0].URL) {
		t.Fatalf("issues: %+v", hub.Issues)
	}

	// The next day, the open pull request is left alone and keeps its place in
	// the tracking issue.
	app.Getenv = reader
	contains(t, app.do(ExitOK, "run", "-c", config, "-o", results, "--memory", filepath.Join(results, "memory.json")), "| `left-pad` | `1.0.1` | a pull request is open | |")
	app.Getenv = writer
	head, body := hub.Pulls[0].Head.SHA, hub.Issues[0].Body
	contains(t, app.do(ExitOK, "publish", "-c", config, "-i", results), "left-pad: unchanged "+hub.Pulls[0].URL)
	if len(hub.Pulls) != 1 || hub.Pulls[0].Head.SHA != head || hub.Issues[0].Body != body {
		t.Error("the second run changed something")
	}

	contains(t, app.do(ExitOK, "digest", "-c", config), "| Waiting for a review | 1 |")
	hub.Issues = append(hub.Issues, &githubtest.Issue{Number: 2, Title: "Mendwire week 1999-W01", State: "open", Names: []string{"mendwire-digest"}})
	hub.Refuse = func(r *http.Request) bool { return r.Method == http.MethodPatch }
	if text := app.do(ExitError, "digest", "-c", config, "--post"); len(hub.Issues) != 3 {
		t.Errorf("%d issues after posting the digest", len(hub.Issues))
	} else {
		contains(t, text, hub.Issues[2].URL+"\n", "close the earlier summary: ")
	}
}

// noDocker is a computer that cannot run the other scanners.
type noDocker struct{ localTools }

func (noDocker) Available(name string) bool { return name != "docker" }

// The exit code is all that makes a workflow red.
// The lead has a model of its own here, and gets only the key of that one.
func TestARunWithALead(t *testing.T) {
	t.Parallel()
	const reply = `{"choices":[{"message":{"role":"assistant","tool_calls":[{"id":"1","type":"function","function":{"name":"submit_answer",` +
		`"arguments":"{\"why\":\"Two packages of a small shop.\",\"jobs\":[{\"job\":2,\"usd\":1,\"why\":\"Updates cost nothing.\"}],\"left_out\":[{\"job\":1,\"why\":\"Nobody can reach it.\"}]}"}}]}}],"usage":{"cost":0.1}}`
	var asked []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		asked = append(asked, r.Header.Get("Authorization")+string(body))
		_, _ = io.WriteString(w, reply)
	}))
	defer server.Close()

	app := newApp(t)
	app.Runner = fakeNPM{}
	app.Endpoints.OSV = osv(t,
		flaw{id: "GHSA-2", alias: "CVE-2026-2", summary: "a", ecosystem: "npm", name: "left-pad", version: "1.0.0", fixed: "1.0.1"},
		flaw{id: "GHSA-3", alias: "CVE-2026-3", summary: "b", ecosystem: "npm", name: "tiny-pad", version: "1.0.0", fixed: "1.0.1"})
	app.Endpoints.Clone = repository(t, map[string]string{
		"package-lock.json": `{"packages":{"node_modules/left-pad":{"version":"1.0.0"},"node_modules/tiny-pad":{"version":"1.0.0"}}}`,
	}) + "/"
	app.Getenv = environment(map[string]string{"LEAD_KEY": "sk-lead", "WORK_KEY": "sk-work"})
	path := settings(t, "version: 1\nmode: pull-request\nsources: {vendor: false}\nproviders:\n  - {name: lead, url: '"+server.URL+"', key: LEAD_KEY}\n  - {name: work, url: '"+server.URL+"', key: WORK_KEY}\n"+
		"triage: {mode: lead, model: work/m, max_budget_usd: 1.6}\nplan: {enabled: true, model: lead/m}\nrepositories: [{name: acme/web}]\n")
	text := app.do(ExitOK, "run", "-c", path, "-o", filepath.Join(t.TempDir(), "results"))
	contains(t, text, "### The plan of the run", "Two packages of a small shop.", "Planned by `lead/m` for $0.10.",
		"| acme/web | updates | the lead | done |", "| acme/web | vulnerabilities, high or critical | the lead | left out | $0.00 |  | Nobody can reach it. |", "| `left-pad` | `1.0.1` | fixed |")
	if len(asked) != 1 || !strings.HasPrefix(asked[0], "Bearer sk-lead") || strings.Contains(asked[0], "sk-work") {
		t.Errorf("the models were asked %d times: %.300q", len(asked), asked)
	}

	// Without a terminal, nobody can say yes while it runs.
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	path = settings(t, string(data)+"ask_first: {jobs: [plan, question]}\n")
	text = app.do(ExitOK, "run", "-c", path, "-o", filepath.Join(t.TempDir(), "results"))
	contains(t, text, "| plan |  | $0.50 | It needs a yes, and nobody was there to ask. |", "| question | acme/web: left-pad | $1.00 | It needs a yes", "| `left-pad` | `1.0.1` | fixed |")
	if len(asked) != 1 {
		t.Errorf("a model was asked without a yes: %.300q", asked[1:])
	}
	text = app.do(ExitOK, "run", "-c", path, "-o", filepath.Join(t.TempDir(), "results"), "--approve", "plan")
	contains(t, text, "Two packages of a small shop.")
	if len(asked) != 2 {
		t.Errorf("the lead was asked %d times", len(asked)-1)
	}
}

func TestJobsThatNeedAYes(t *testing.T) {
	t.Parallel()
	app := newApp(t)
	path := settings(t, "version: 1\nask_first: {jobs: [repair]}\nrepositories: [{name: acme/web}]\n")
	for approval, want := range map[string]string{
		"repairs": `--approve: "repairs" names no job. Write "all", or one of question, code, access, repair, workaround, repair-code, review, plan`, "all,repair:next": `"repair:next" names no repository`,
	} {
		contains(t, app.do(ExitError, "run", "-c", path, "--approve", approval), want)
	}
}

func TestARunFailsWhenItCouldNotCheckEverything(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct{ lockfile, scanners string }{
		"a file that nobody can read": {"{", "{}"},
		"a scanner that cannot run":   {lockfile("1.0.0"), "{gitleaks: true}"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			app := newApp(t)
			app.Runner, app.Endpoints.Clone = noDocker{}, repository(t, map[string]string{"package-lock.json": tt.lockfile})+"/"
			config := settings(t, "version: 1\nmode: report\nsources: {vendor: false}\nscanners: "+tt.scanners+"\nrepositories:\n  - name: acme/web\n")
			contains(t, app.do(ExitError, "run", "-c", config, "-o", filepath.Join(t.TempDir(), "results")), "could not fully check: acme/web")
		})
	}
}

func TestPublishFailsWhenGitHubRefusesAnUpdate(t *testing.T) {
	t.Parallel()
	app := newApp(t)
	app.Runner, app.Endpoints.Clone = fakeNPM{}, origin(t)+"/"
	hub := githubtest.New(t)
	config := settings(t, "version: 1\nmode: pull-request\nsources: {vendor: false}\nrepositories:\n  - name: acme/web\n")
	results := filepath.Join(t.TempDir(), "results")
	app.do(ExitOK, "run", "-c", config, "-o", results)
	app.Getenv, app.Endpoints.GitHub = environment(map[string]string{writeTokenVariable: githubtest.Token}), hub.URL()
	hub.Refuse = func(r *http.Request) bool { return strings.HasSuffix(r.URL.Path, "/graphql") }
	contains(t, app.do(ExitError, "publish", "-c", config, "-i", results), "left-pad: failed")
}

// On a computer of a person, publish can use the login of gh, and says so. A
// workflow never does, and a run has no use for it, because it could write.
func TestPublishWithTheLoginOfGh(t *testing.T) {
	t.Parallel()
	app := newApp(t)
	app.Runner, app.Endpoints.Clone = fakeNPM{}, origin(t)+"/"
	hub := githubtest.New(t)
	config := settings(t, "version: 1\nmode: pull-request\nsources: {vendor: false}\nrepositories:\n  - name: acme/web\ntracker: {repository: acme/security}\n")
	results := filepath.Join(t.TempDir(), "results")
	app.do(ExitOK, "run", "-c", config, "-o", results)
	app.Endpoints.GitHub, app.Runner, app.UseLogin = hub.URL(), loggedIn{}, true

	app.Getenv = environment(map[string]string{hereVariable: "acme/security"})
	contains(t, app.do(ExitError, "publish", "-c", config, "-i", results), "MENDWIRE_WRITE_TOKEN is not set")
	app.Getenv = environment(nil)
	contains(t, app.do(ExitOK, "publish", "-c", config, "-i", results), "Pull requests for acme come from the login of gh.", "1 created")
	if len(hub.Pulls) != 1 || len(hub.Issues) != 1 {
		t.Errorf("%d pull requests, %d issues", len(hub.Pulls), len(hub.Issues))
	}
	if key, err := app.readToken(t.Context(), "acme"); key != "" || err != nil {
		t.Errorf("a run would read with %q, %v", key, err)
	}
}

// The token that GitHub gives every workflow is enough for the issues in the
// workflow's own repository, and for nothing else.
func TestIssuesNeedOnlyTheBuiltInToken(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		env  map[string]string
		want int
		text string
	}{
		{"own repository", map[string]string{"GITHUB_TOKEN": githubtest.Token, hereVariable: "Acme/security"}, ExitOK, "1 created"},
		{"on a computer", map[string]string{"GITHUB_TOKEN": githubtest.Token}, ExitOK, "1 created"},
		{"on a computer, personal token", map[string]string{"GH_TOKEN": "wrong", writeTokenVariable: githubtest.Token}, ExitOK, "1 created"},
		{"own repository, personal token", map[string]string{hereVariable: "acme/security", writeTokenVariable: githubtest.Token}, ExitOK, "1 created"},
		{"own repository, both tokens", map[string]string{"GITHUB_TOKEN": githubtest.Token, hereVariable: "acme/security", writeTokenVariable: "wrong"}, ExitOK, "1 created"},
		{"another repository", map[string]string{"GITHUB_TOKEN": githubtest.Token, hereVariable: "acme/web"}, ExitError, "no token for the issues in acme/security"},
		{"another repository, personal token", map[string]string{"GITHUB_TOKEN": "wrong", hereVariable: "acme/web", writeTokenVariable: githubtest.Token}, ExitOK, "1 created"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			app := newApp(t)
			app.Endpoints.Clone = origin(t) + "/"
			hub := githubtest.New(t)
			config := settings(t, "version: 1\nsources: {vendor: false}\nrepositories:\n  - name: acme/web\ntracker: {repository: acme/security}\n")
			results := filepath.Join(t.TempDir(), "results")
			app.do(ExitOK, "run", "-c", config, "-o", results)
			app.Endpoints.GitHub, app.Getenv = hub.URL(), environment(tt.env)
			contains(t, app.do(tt.want, "publish", "-c", config, "-i", results), tt.text)
			if len(hub.Pulls) != 0 {
				t.Errorf("pull requests: %+v", hub.Pulls)
			}
		})
	}
}

// Nobody notices that a token may not write before the agent did its work.
func TestRefusedResultsCanBePublishedAgain(t *testing.T) {
	t.Parallel()
	app, hub := newApp(t), githubtest.New(t)
	app.Runner = fakeNPM{}
	app.Endpoints.Clone = origin(t) + "/"
	config := settings(t, "version: 1\nmode: pull-request\nsources: {vendor: false}\nrepositories:\n  - name: acme/web\n    test: [\"true\"]\n")
	results := filepath.Join(t.TempDir(), "results")
	app.do(ExitOK, "run", "-c", config, "-o", results)
	app.Endpoints.GitHub, app.Getenv = hub.URL(), environment(map[string]string{writeTokenVariable: githubtest.Token})

	hub.Refuse = func(r *http.Request) bool { return r.Method == http.MethodPost }
	contains(t, app.do(ExitError, "publish", "-c", config, "-i", results), "403", "the same results can be published again within 8 hours after the run")
	hub.Refuse = nil
	contains(t, app.do(ExitOK, "publish", "-c", config, "-i", results), "left-pad: created")
}

func TestAStoppedPublishFails(t *testing.T) {
	t.Parallel()
	app, hub := newApp(t), githubtest.New(t)
	app.Endpoints.Clone = origin(t) + "/"
	config := settings(t, "version: 1\nsources: {vendor: false}\nrepositories:\n  - name: acme/web\ntracker: {repository: acme/security}\n")
	results := filepath.Join(t.TempDir(), "results")
	app.do(ExitOK, "run", "-c", config, "-o", results)
	app.Endpoints.GitHub, app.Getenv = hub.URL(), environment(map[string]string{"GITHUB_TOKEN": githubtest.Token})
	stopped, stop := context.WithCancel(t.Context())
	stop()
	if code := app.Run(stopped, []string{"publish", "-c", config, "-i", results}); code != ExitError {
		t.Errorf("exit %d without a word about the issues", code)
	}
}

// GitHub can repeat a job of last week. What was found since then would look as
// if it were resolved. An answer to a question is still an answer, but the state
// of Mendwire's own issue can be newer.
func TestOldResultsAreRefused(t *testing.T) {
	t.Parallel()
	app, hub := newApp(t), githubtest.New(t)
	app.Endpoints.GitHub, app.Getenv = hub.URL(), environment(map[string]string{"GITHUB_TOKEN": githubtest.Token})
	config := settings(t, "version: 1\nrepositories:\n  - name: acme/web\ntracker: {repository: acme/security}\n")
	save := func(age time.Duration, issue int) string {
		dir := t.TempDir()
		if err := bundle.Write(dir, bundle.Bundle{Issue: issue, FinishedAt: time.Now().UTC().Add(-age), Repositories: []bundle.Repository{{Name: "acme/web"}}}); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	app.do(ExitOK, "publish", "-c", config, "-i", save(7*time.Hour, 0))
	contains(t, app.do(ExitError, "publish", "-c", config, "-i", save(50*time.Hour, 0)), "are 50 hours old, and a newer run may know more: start a new one")

	known := `Known. <!-- mendwire {"id":"CVE-2026-1","severity":"high","projects":[{"repository":"acme/web","component":"left-pad@1.0.0","path":"package-lock.json"}]} -->`
	hub.Issues = []*githubtest.Issue{{Number: 1, Title: "CVE-2026-1", Body: known, State: "open", Names: []string{"mendwire"}}}
	for _, tt := range []struct {
		age   time.Duration
		state string
	}{{50 * time.Hour, "open"}, {7 * time.Hour, "closed"}} {
		app.do(ExitOK, "publish", "--issue", "1", "-c", config, "-i", save(tt.age, 1))
		contains(t, hub.Issues[0].Comments[0].Body, "I looked in acme/web and found no")
		if hub.Issues[0].State != tt.state || (hub.Issues[0].Body == known) != (tt.state == "open") {
			t.Errorf("after an answer of %s, the issue is %s:\n%s", tt.age, hub.Issues[0].State, hub.Issues[0].Body)
		}
	}
}

func TestTheSummaryFitsOnThePageOfARun(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "summary.md")
	broken := bundle.Repository{Name: "acme/web", Error: strings.Repeat("no network ", 10)}
	if err := writeSummary(path, config.Default(), bundle.Bundle{Repositories: slices.Repeat([]bundle.Repository{broken}, 10_000)}, nil); err != nil {
		t.Fatal(err)
	}
	if text := read(t, path); len(text) > maxSummary+100 || !strings.HasPrefix(text, "## Mendwire run") || !strings.HasSuffix(text, "GitHub does not show longer summaries.\n") {
		t.Errorf("%d bytes, ending with %q", len(text), text[max(0, len(text)-100):])
	}
}

func TestRunOnlySomeRepositories(t *testing.T) {
	t.Parallel()
	app := newApp(t)
	app.Endpoints.Clone = origin(t) + "/" // it has no acme/api
	config := settings(t, "version: 1\nsources: {vendor: false}\nrepositories:\n  - name: acme/web\n  - name: acme/api\n")
	results := filepath.Join(t.TempDir(), "results")
	contains(t, app.do(ExitError, "run", "-c", config, "-o", results), "acme/api")
	for _, name := range []string{"acme/web", "Acme/Web"} { // GitHub takes both
		text := app.do(ExitOK, "run", "-c", config, "-o", results, "--repository", name)
		contains(t, text, "acme/web")
		if strings.Contains(text, "acme/api") {
			t.Error(text)
		}
	}
	contains(t, app.do(ExitError, "run", "-c", config, "-o", results, "--repository", "acme/app"), "acme/app is not in the configuration")
	contains(t, app.do(ExitError, "run", "-c", settings(t, "version: 1\n"), "-o", results), "the configuration lists no repositories")
}

// Without a folder for the checkouts there is nothing to sum up.
func TestARunThatCannotStart(t *testing.T) {
	app, dir := newApp(t), t.TempDir()
	config := settings(t, "version: 1\nrepositories: [{name: acme/web}]\n")
	t.Setenv("TMPDIR", filepath.Join(dir, "missing"))
	text := app.do(ExitError, "run", "-c", config, "-o", filepath.Join(dir, "results"), "--summary", filepath.Join(dir, "summary.md"))
	if strings.Count(text, "\n") != 1 || !strings.Contains(text, "no such file or directory") || read(t, filepath.Join(dir, "summary.md")) != "" {
		t.Errorf("output:\n%s", text)
	}
}

func TestIssuesNeedATracker(t *testing.T) {
	t.Parallel()
	config := settings(t, "version: 1\nrepositories:\n  - name: acme/web\n")
	for _, args := range [][]string{{"digest"}, {"publish", "--issue", "1"}, {"triage", "--issue", "1"}} {
		contains(t, newApp(t).do(ExitError, append(args, "-c", config)...), "this needs tracker.repository in the configuration")
	}
	contains(t, newApp(t).do(ExitOK, "digest", "--post", "-c", config), "Nothing to post: no tracker is configured.")
}

func TestAPublicTrackerIsRefusedOnce(t *testing.T) {
	t.Parallel()
	app, hub := newApp(t), githubtest.New(t)
	hub.Private = false
	app.Endpoints.GitHub, app.Getenv = hub.URL(), environment(map[string]string{"GITHUB_TOKEN": githubtest.Token})
	dir := project(t, map[string]string{
		"mendwire.yml": "version: 1\nrepositories:\n  - name: acme/web\ntracker: {repository: acme/security}\n",
		"result.json":  fmt.Sprintf(`{"version":1,"finished_at":%q,"repositories":[{"name":"acme/web","triage":{"cost_usd":1}}]}`, time.Now().Format(time.RFC3339)),
	})
	text := app.do(ExitError, "publish", "-c", filepath.Join(dir, "mendwire.yml"), "-i", dir)
	if strings.Count(text, "is public") != 1 || strings.Contains(text, "0 created") {
		t.Error(text)
	}
}

func TestResultsCannotAddRepositories(t *testing.T) {
	t.Parallel()
	app := newApp(t)
	hub := githubtest.New(t)
	app.Endpoints.GitHub, app.Getenv = hub.URL(), environment(map[string]string{"GITHUB_TOKEN": githubtest.Token})
	dir := project(t, map[string]string{
		"mendwire.yml": "version: 1\nrepositories:\n  - name: acme/web\ntracker: {repository: acme/security}\n",
		"result.json":  fmt.Sprintf(`{"version":1,"finished_at":%q,"repositories":[{"name":"evil/repo"}]}`, time.Now().Format(time.RFC3339)),
	})
	contains(t, app.do(ExitError, "publish", "-c", filepath.Join(dir, "mendwire.yml"), "-i", dir), "evil/repo, which is not in the configuration")
	if hub.Writes != 0 {
		t.Errorf("%d writes", hub.Writes)
	}
}

func TestReportModeWritesNothing(t *testing.T) {
	t.Parallel()
	app := newApp(t)
	app.Endpoints.Clone = origin(t) + "/"
	config := settings(t, "version: 1\nsources: {vendor: false}\nrepositories:\n  - name: acme/web\n")
	results := filepath.Join(t.TempDir(), "results")
	contains(t, app.do(ExitOK, "run", "-c", config, "-o", results), "fixed in `1.0.1`")
	contains(t, app.do(ExitOK, "publish", "-c", config, "-i", results), "Nothing to publish")
}

// With a wrong clock in the other job, these results would be the newest ones for
// years, and nothing would change any more.
func TestResultsCannotComeFromTheFuture(t *testing.T) {
	t.Parallel()
	dir, now := t.TempDir(), time.Now().UTC()
	for _, started := range []time.Time{now.Add(-time.Hour), now.AddDate(9, 0, 0)} {
		if err := bundle.Write(dir, bundle.Bundle{StartedAt: started}); err != nil {
			t.Fatal(err)
		}
		got, err := readResults(config.Default(), dir)
		if past := started.Before(now); err != nil || got.StartedAt.After(time.Now()) || got.StartedAt.Equal(started) != past {
			t.Errorf("%s: %s, %v", started, got.StartedAt, err)
		}
	}
}
