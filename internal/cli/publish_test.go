package cli

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/githubtest"
	"github.com/yezz123/mendwire/internal/memory"
)

// declinedApp returns an app and the results of a run. In acme/web, ana has closed a
// pull request of Mendwire two days ago. asked gets every request to GitHub.
func declinedApp(t *testing.T, settingsText string) (app *testApp, hub *githubtest.Server, publish []string, asked *[]string) {
	t.Helper()
	app, hub = newApp(t), githubtest.New(t)
	app.Endpoints.GitHub = hub.URL()
	app.Getenv = environment(map[string]string{writeTokenVariable: githubtest.Token})
	closed := time.Now().AddDate(0, 0, -2)
	pull := &github.PullRequest{
		Number: 1, URL: "https://github.com/acme/web/pull/1", State: "closed", ClosedAt: &closed, UpdatedAt: closed,
		Title: "[mendwire] Fix CVE-2026-1 in left-pad: update to 1.0.1", Body: `<!-- mendwire {"head":"abc"} -->`,
	}
	pull.Head.Ref, pull.Head.Label = "mendwire/npm/left-pad", "acme:mendwire/npm/left-pad"
	ana := github.User{Login: "ana", Type: "User"}
	hub.Pulls, hub.Closers[1] = []*github.PullRequest{pull}, ana
	hub.PullComments[1] = []github.Comment{{Body: "We stay on 1.0.0 until March.", User: ana, CreatedAt: closed}}
	asked = &[]string{}
	hub.Refuse = func(r *http.Request) bool { *asked = append(*asked, r.Method+" "+r.URL.String()); return false }

	results := t.TempDir()
	if err := bundle.Write(results, bundle.Bundle{StartedAt: time.Now(), FinishedAt: time.Now(), Repositories: []bundle.Repository{{Name: "acme/web"}}}); err != nil {
		t.Fatal(err)
	}
	return app, hub, []string{"publish", "-c", settings(t, settingsText), "-i", results}, asked
}

// nothingSaid makes sure that neither the log nor the journal repeats what ana wrote.
func nothingSaid(t *testing.T, app *testApp, log string) {
	t.Helper()
	run := journals(t, app)[0]
	text, err := os.ReadFile(filepath.Join(app.Journal, run.ID+".jsonl"))
	if err != nil || run.Start.Command != "publish" {
		t.Fatalf("the journal is about %q, %v", run.Start.Command, err)
	}
	for _, part := range []string{"March", "ana", "without merging"} {
		if strings.Contains(log, part) || strings.Contains(string(text), part) {
			t.Errorf("%q is in the log or in the journal:\n%s\n%s", part, log, text)
		}
	}
}

const declinedSettings = "version: 1\nmode: pull-request\nrepositories:\n  - name: acme/web\n"

func TestPublishWritesDownWhatPeopleDecided(t *testing.T) {
	t.Parallel()
	app, hub, publish, asked := declinedApp(t, declinedSettings)
	folder := filepath.Join(t.TempDir(), "decisions")
	app.do(ExitOK, publish...)
	without := *asked
	if _, err := os.Stat(folder); err == nil || slices.ContainsFunc(without, func(request string) bool {
		return strings.Contains(request, "state=closed") || strings.Contains(request, "/issues/")
	}) {
		t.Errorf("without the flag it asked for %q", without)
	}

	*asked = nil
	app.Journal = t.TempDir()
	publish = append(publish, "--memory", folder)
	text := app.do(ExitOK, publish...)
	contains(t, text, "Decisions of people about pull requests: 1.\n")
	nothingSaid(t, app, text)
	if more := *asked; len(more) != len(without)+3 || !slices.Equal(more[:len(without)], without) {
		t.Errorf("it asked for %q, and without the flag for %q", more, without)
	}
	want := []memory.Fact{{
		Kind: memory.Decision, Text: "The update of `left-pad` to `1.0.1` was closed without merging. `ana` wrote: \"We stay on 1.0.0 until March.\"",
		Link: "https://github.com/acme/web/pull/1", Learned: day(2),
	}}
	if got, err := memory.Load(folder, "acme/web", time.Now()); err != nil || !slices.Equal(got, want) {
		t.Errorf("got %+v, %v", got, err)
	}

	// The folder can be the one where a team on this computer keeps its facts.
	learned := fact("Uploads come in through POST /files.", 0)
	if err := memory.Save(folder, "acme/web", []memory.Fact{learned}, time.Now()); err != nil {
		t.Fatal(err)
	}
	app.do(ExitOK, publish...)
	if got, err := memory.Load(folder, "acme/web", time.Now()); err != nil || !slices.Equal(got, append(want, learned)) {
		t.Errorf("got %+v, %v", got, err)
	}

	// Somebody opened it again.
	hub.Pulls[0].State, hub.Pulls[0].ClosedAt = "open", nil
	contains(t, app.do(ExitOK, publish...), "Decisions of people about pull requests: 0.\n")
	if got, known, _, err := memory.Decided(folder, "acme/web", time.Now()); err != nil || !known || len(got) > 0 {
		t.Errorf("got %+v, known %v, %v", got, known, err)
	}
	if got, err := memory.Load(folder, "acme/web", time.Now()); err != nil || !slices.Equal(got, []memory.Fact{learned}) {
		t.Errorf("got %+v, %v", got, err)
	}
}

// Without the time to ask about all repositories, others have to be first in the
// next run.
func TestAllRepositoriesGetTheirTurn(t *testing.T) {
	t.Parallel()
	const repositories = 12
	var text strings.Builder
	text.WriteString("version: 1\nmode: pull-request\nrepositories:\n")
	for i := range repositories {
		fmt.Fprintf(&text, "  - name: acme/web%d\n", i)
	}
	app, hub, _, _ := declinedApp(t, declinedSettings)
	cfg, err := centralConfig(settings(t, text.String()), nil)
	if err != nil {
		t.Fatal(err)
	}
	first := map[string]bool{}
	hub.Pulls = nil
	for range 20 {
		var asked []string
		hub.Refuse = func(r *http.Request) bool { asked = append(asked, r.URL.Path); return false }
		app.writeDecisions(t.Context(), cfg, t.TempDir(), time.Minute)
		if len(asked) != repositories {
			t.Fatalf("it asked for %q", asked)
		}
		first[asked[0]] = true
	}
	if len(first) < 3 {
		t.Errorf("only %v was first", first)
	}
}

func TestDecisionsEndWithTheirTime(t *testing.T) {
	t.Parallel()
	app, hub, _, _ := declinedApp(t, declinedSettings)
	cfg, err := centralConfig(settings(t, declinedSettings+"  - name: acme/api\n  - name: acme/docs\n"), nil)
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	hub.Refuse = func(*http.Request) bool { <-stop; return true }
	folder, start := t.TempDir(), time.Now()
	app.writeDecisions(t.Context(), cfg, folder, 300*time.Millisecond)
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("it took %v", took)
	}
	contains(t, app.stderr.String(), "level=WARN", "there was no time to read all that people decided", "repositories=3")
	if files, _ := filepath.Glob(filepath.Join(folder, "*")); len(files) > 0 {
		t.Errorf("it wrote %v", files)
	}
}

// What people decided is nice to know. The issues and the pull requests matter.
func TestPublishWorksWithoutTheDecisions(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(hub *githubtest.Server, folder string){
		"GitHub refuses the list": func(hub *githubtest.Server, _ string) {
			hub.Refuse = func(r *http.Request) bool {
				return r.URL.Query().Get("sort") == "updated" && strings.HasSuffix(r.URL.Path, "/pulls")
			}
		},
		"GitHub refuses the comments": func(hub *githubtest.Server, _ string) {
			hub.Refuse = func(r *http.Request) bool { return strings.HasSuffix(r.URL.Path, "/issues/1/comments") }
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			app, hub, publish, _ := declinedApp(t, declinedSettings)
			folder := filepath.Join(t.TempDir(), "decisions")
			change(hub, folder)
			app.Journal = t.TempDir()
			text := app.do(ExitOK, append(publish, "--memory", folder)...)
			contains(t, text, "level=WARN", "could not write down what people decided", "repository=acme/web")
			nothingSaid(t, app, text)
			// The next job takes the folder, and finds nothing about this repository.
			if files, err := os.ReadDir(folder); err != nil || len(files) > 0 {
				t.Errorf("the folder has %v, %v", files, err)
			}
		})
	}
}

func TestPublishWorksWithoutAFolder(t *testing.T) {
	t.Parallel()
	app, _, publish, asked := declinedApp(t, declinedSettings)
	folder := filepath.Join(t.TempDir(), "decisions")
	if err := os.WriteFile(folder, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	contains(t, app.do(ExitOK, append(publish, "--memory", folder)...), "level=WARN", "there is no place for what people decided")
	if slices.ContainsFunc(*asked, func(request string) bool { return strings.Contains(request, "state=closed") }) {
		t.Errorf("it asked for %q", *asked)
	}
}

func TestPublishDoesAllItsWorkWhenGitHubHidesTheDecisions(t *testing.T) {
	t.Parallel()
	app := newApp(t)
	app.Runner, app.Endpoints.Clone = fakeNPM{}, origin(t)+"/"
	config := settings(t, "version: 1\nmode: pull-request\nsources: {vendor: false}\nrepositories:\n  - name: acme/web\ntracker: {repository: acme/security}\n")
	results := filepath.Join(t.TempDir(), "results")
	app.do(ExitOK, "run", "-c", config, "-o", results)

	hub, refused := githubtest.New(t), 0
	hub.Refuse = func(r *http.Request) bool {
		if strings.HasSuffix(r.URL.Path, "/pulls") && r.URL.Query().Get("state") == "closed" {
			refused++
			return true
		}
		return false
	}
	app.Getenv, app.Endpoints.GitHub = environment(map[string]string{writeTokenVariable: githubtest.Token}), hub.URL()
	text := app.do(ExitOK, "publish", "-c", config, "-i", results, "--memory", filepath.Join(t.TempDir(), "decisions"))
	contains(t, text, "left-pad: created", "Tracking issues: 1 created", "could not write down what people decided")
	if len(hub.Pulls) != 1 || len(hub.Issues) != 1 || refused != 1 {
		t.Errorf("%d pull requests and %d issues after %d refusals", len(hub.Pulls), len(hub.Issues), refused)
	}
}

func TestDecisionsNeedTheKeyForPullRequests(t *testing.T) {
	t.Parallel()
	empty := func(folder string) {
		t.Helper()
		if files, err := os.ReadDir(folder); err != nil || len(files) > 0 {
			t.Errorf("the folder has %v, %v", files, err)
		}
	}
	app, _, publish, asked := declinedApp(t, declinedSettings)
	app.Getenv = environment(nil)
	folder := filepath.Join(t.TempDir(), "decisions")
	text := app.do(ExitError, append(publish, "--memory", folder)...)
	contains(t, text, "MENDWIRE_WRITE_TOKEN is not set", "level=WARN", "could not ask what people decided", "owner=acme")
	if len(*asked) > 0 {
		t.Errorf("it asked for %q", *asked)
	}
	empty(folder)

	app, _, publish, asked = declinedApp(t, strings.Replace(declinedSettings, "pull-request", "report", 1))
	folder = filepath.Join(t.TempDir(), "decisions")
	contains(t, app.do(ExitOK, append(publish, "--memory", folder)...), "Nothing to publish")
	if len(*asked) > 0 {
		t.Errorf("in report mode it asked for %q", *asked)
	}
	empty(folder)
	contains(t, app.do(ExitError, append(publish, "--memory", folder, "--issue", "7")...), "[issue memory]")

	folder = filepath.Join(t.TempDir(), "decisions")
	contains(t, app.do(ExitError, "publish", "-c", publish[2], "-i", t.TempDir(), "--memory", folder), "mendwire: ")
	empty(folder)
}
