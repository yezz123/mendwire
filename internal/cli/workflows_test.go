package cli

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/githubtest"
	"github.com/yezz123/mendwire/internal/gittest"
)

// auditor answers as zizmor about one workflow: its action has no fixed commit
// while there is a tag.
type auditor struct{ execx.System }

func (auditor) Run(ctx context.Context, command execx.Command) (string, error) {
	if command.Name != "docker" {
		return execx.System{}.Run(ctx, command)
	}
	report := []any{}
	for _, arg := range command.Args {
		dir, isProject := strings.CutSuffix(strings.TrimPrefix(arg, `type=bind,"source=`), `",target=/src,readonly`)
		if !isProject {
			continue
		}
		text, err := os.ReadFile(filepath.Join(dir, ".github", "workflows", "ci.yml"))
		if err != nil {
			return "", err
		}
		if strings.Contains(string(text), "@v4") {
			report = append(report, map[string]any{
				"ident": "unpinned-uses", "desc": "unpinned action reference", "url": "https://docs.zizmor.sh/audits/#unpinned-uses", "determinations": map[string]string{"severity": "High"},
				"locations": []any{map[string]any{
					"symbolic": map[string]any{"kind": "Primary", "key": map[string]any{"Local": map[string]string{"verbatim_path": "/src/.github/workflows/ci.yml"}}},
					"concrete": map[string]any{"location": map[string]any{"start_point": map[string]int{"row": 4}}},
				}},
			})
		}
	}
	return "", json.NewEncoder(command.Stdout).Encode(report)
}

func (auditor) Available(string) bool { return true }

// The whole way, from an unsafe workflow to a draft pull request. The project
// asks for repairs itself, which must not count.
func TestAWorkflowIsRepairedOnlyWithTheOption(t *testing.T) {
	t.Parallel()
	const before = "on: push\njobs:\n  test:\n    steps:\n      - uses: acme/action@v4\n"
	app := newApp(t)
	app.Runner = auditor{}
	repositories := t.TempDir()
	app.Endpoints.Clone = repositories + "/"
	for name, files := range map[string]map[string]string{
		"acme/web": {".github/workflows/ci.yml": before, "mendwire.yml": "version: 1\nmode: pull-request\nscanners: {zizmor: true, fix_workflows: true}\n"},
		// The tests cannot reach other repositories, so this one has the same owner.
		"acme/action": {"action.yml": "name: Action\n"},
	} {
		if err := os.MkdirAll(filepath.Join(repositories, "acme"), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(gittest.Repository(t, files), filepath.Join(repositories, name+".git")); err != nil {
			t.Fatal(err)
		}
	}
	action := filepath.Join(repositories, "acme/action.git")
	gittest.Git(t, action, "tag", "v4")
	commit := strings.TrimSpace(gittest.Git(t, action, "rev-parse", "v4"))
	hub := githubtest.New(t)
	app.Endpoints.GitHub = hub.URL()

	const central = "version: 1\nmode: pull-request\nsources: {vendor: false}\nrepositories:\n  - {name: acme/web}\ntracker: {repository: acme/security}\n"
	publish := func(config string) string {
		t.Helper()
		config = settings(t, config)
		results := filepath.Join(t.TempDir(), "results")
		app.Getenv = environment(map[string]string{readTokenVariable: githubtest.Token})
		text := app.do(ExitOK, "run", "--output", results, "--config", config)
		app.Getenv = environment(map[string]string{writeTokenVariable: githubtest.Token})
		return text + app.do(ExitOK, "publish", "--input", results, "--config", config)
	}

	publish(central + "scanners: {zizmor: true}\n")
	if len(hub.Pulls) != 0 || len(hub.Commits) != 0 || len(hub.Issues) != 1 {
		t.Fatalf("without the option: %d pull requests, %d commits, %d issues", len(hub.Pulls), len(hub.Commits), len(hub.Issues))
	}

	text := publish(central + "scanners: {zizmor: true, fix_workflows: true}\n")
	contains(t, text, "Ready for a draft pull request", "acme/web workflows: created https://github.test/pull/1")
	if len(hub.Pulls) != 1 || !hub.Pulls[0].Draft {
		t.Fatalf("pull requests: %+v", hub.Pulls)
	}
	want := strings.Replace(before, "@v4", "@"+commit+" # v4", 1)
	if got := hub.Commits[hub.Pulls[0].Head.SHA].Files; len(got) != 1 || got[".github/workflows/ci.yml"] != want {
		t.Errorf("files: %v", got)
	}
	contains(t, hub.Issues[0].Body, "[A pull request](https://github.test/pull/1) repairs some of them")
}
