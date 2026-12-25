package cli

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/access"
	"github.com/yezz123/mendwire/internal/githubtest"
	"github.com/yezz123/mendwire/internal/journal"
)

// journals returns what the commands wrote down, the first one first.
func journals(t *testing.T, app *testApp) []journal.Run {
	t.Helper()
	runs, err := (&journal.Reader{Folder: app.Journal}).Runs(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	slices.SortFunc(runs, func(a, b journal.Run) int { return a.Started.Compare(b.Started) })
	return runs
}

func TestJournalOfARunAndItsPullRequest(t *testing.T) {
	t.Parallel()
	app := newApp(t)
	app.Journal, app.Runner = t.TempDir(), fakeNPM{}
	app.Endpoints.Clone = origin(t) + "/"
	hub := githubtest.New(t)
	config := settings(t, "version: 1\nmode: pull-request\nsources: {vendor: false}\nrepositories:\n  - name: acme/web\n    test: [\"grep -q 1.0.1 package-lock.json\"]\n")
	results := filepath.Join(t.TempDir(), "results")
	app.Getenv = environment(map[string]string{readTokenVariable: githubtest.Token})
	app.do(ExitOK, "run", "-c", config, "-o", results)
	app.Endpoints.GitHub = hub.URL()
	app.Getenv = environment(map[string]string{writeTokenVariable: githubtest.Token})
	app.do(ExitOK, "publish", "-c", config, "-i", results)
	app.do(ExitError, "run", "-c", config, "-o", results) // it refuses the write token
	app.do(ExitOK, "version")

	runs := journals(t, app)
	if len(runs) != 3 {
		t.Fatalf("%d journals: %+v", len(runs), runs)
	}
	run, publish, refused := runs[0], runs[1], runs[2]
	if run.Start.Command != "run" || run.State != journal.Finished || len(run.Repositories) != 1 || len(run.Logs) == 0 {
		t.Errorf("%+v", run)
	}
	if found := run.Repositories[0]; found.Name != "acme/web" || found.Findings != 1 || found.Urgent != 1 || found.Updates != 1 {
		t.Errorf("%+v", found)
	}
	if update := run.Updates[0]; update.Package != "left-pad" || update.From != "1.0.0" || update.To != "1.0.1" || update.Status != "fixed" ||
		update.TestsAfter != "passed" || !update.Ready || update.Reason != "" || !slices.Equal(update.Vulnerabilities, []string{"CVE-2026-1"}) {
		t.Errorf("%+v", update)
	}
	if len(publish.Pulls) != 1 || publish.Pulls[0].Status != "created" || publish.Pulls[0].URL != hub.Pulls[0].URL {
		t.Errorf("%+v", publish.Pulls)
	}
	if refused.State != journal.Failed {
		t.Errorf("%+v", refused)
	}
	contains(t, refused.Error, "keep the write token in the publish job")
}

// A workflow keeps its journal in its repository, for everybody who can read that.
func TestJournalInAWorkflow(t *testing.T) {
	t.Parallel()
	dir := project(t, map[string]string{"package-lock.json": lockfile("1.0.0")})
	for name, tt := range map[string]struct {
		public    bool
		variables map[string]string
		journals  int
		says      string
	}{
		"private":               {variables: map[string]string{"GITHUB_TOKEN": githubtest.Token}, journals: 1},
		"only another token":    {variables: map[string]string{"GITHUB_TOKEN": "of another", readTokenVariable: githubtest.Token}, journals: 1},
		"public":                {public: true, variables: map[string]string{"GITHUB_TOKEN": githubtest.Token}, says: "acme/security is public"},
		"nobody says it":        {says: "GitHub does not say that acme/security is private. Give this step a GITHUB_TOKEN"},
		"no journal, no answer": {variables: map[string]string{"off": "yes"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			app := newApp(t)
			hub := githubtest.New(t)
			hub.Private = !tt.public
			app.Endpoints.GitHub = hub.URL()
			variables := map[string]string{access.HereVariable: "acme/security"}
			maps.Copy(variables, tt.variables)
			app.Getenv = environment(variables)
			folder := t.TempDir()
			if variables["off"] == "" {
				app.Journal = folder
			}
			text := app.do(ExitFindings, "check", dir)
			if strings.Contains(text, "nothing is written into the journal") != (tt.says != "") || !strings.Contains(text, tt.says) {
				t.Errorf("it says:\n%s", text)
			}
			if files, err := os.ReadDir(folder); err != nil || len(files) != tt.journals {
				t.Errorf("%d journals, %v", len(files), err)
			}
		})
	}
}

func TestJournalOfACheck(t *testing.T) {
	t.Parallel()
	app := newApp(t)
	app.Journal = t.TempDir()
	dir := project(t, map[string]string{"package-lock.json": lockfile("1.0.0")})
	app.do(ExitFindings, "check", dir)
	run := journals(t, app)[0]
	if run.State != journal.Finished || len(run.Repositories) != 1 {
		t.Fatalf("%+v", run)
	}
	if found := run.Repositories[0]; found.Name != filepath.Base(dir) || found.Findings != 1 || found.Urgent != 1 {
		t.Errorf("%+v", found)
	}
}

func TestJournalOfATriage(t *testing.T) {
	t.Parallel()
	app := newApp(t)
	app.Journal, app.Runner = t.TempDir(), &fakeClaude{answer: saysAffected}
	dir := project(t, map[string]string{"package-lock.json": lockfile("1.0.0"), "index.js": "require('left-pad')('x', 3)\n"})
	app.do(ExitOK, "triage", dir, "-c", settings(t, "version: 1\ntriage: {second_look: true}\n"))
	run := journals(t, app)[0]
	if run.Start.Project != filepath.Base(dir) || len(run.Works) != 2 || run.Works[0].Subject != "left-pad" || run.Works[1].Kind != "second-look" || run.Total.CostUSD != 0.2 {
		t.Errorf("%+v", run)
	}
	want := journal.Answer{
		Vulnerability: "CVE-2026-1", Package: "left-pad", Ecosystem: "npm", Verdict: "affected", Reach: "hard", Priority: "critical", Reason: "The page pads every name with it.",
	}
	answer := run.Answers[0]
	if !slices.Equal(answer.Versions, []string{"1.0.0"}) || !slices.Equal(answer.Proof, []string{"index.js:1"}) {
		t.Errorf("%+v", answer)
	}
	if answer.Versions, answer.Proof = nil, nil; answer.Reason != want.Reason || answer.Verdict != want.Verdict || answer.Priority != want.Priority || answer.Reach != want.Reach {
		t.Errorf("%+v, want %+v", answer, want)
	}
}

func TestAJournalThatCannotBeWrittenStopsNothing(t *testing.T) {
	t.Parallel()
	app := newApp(t)
	dir := project(t, map[string]string{"package-lock.json": lockfile("1.0.0")})
	app.Journal = filepath.Join(dir, "package-lock.json", "journal")
	contains(t, app.do(ExitFindings, "check", dir), "nothing is written into the journal", "left-pad")
}
