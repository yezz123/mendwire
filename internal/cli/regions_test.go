package cli

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/githubtest"
)

// regionSettings are those of a central repository that knows where acme/web runs.
const regionSettings = `version: 1
sources: {vendor: false}
organization: {notes: organization.md}
regions:
  - {name: north, notes: north.md, deployments: north.json}
  - {name: south, notes: south.md}
repositories:
  - name: acme/web
    regions: [north, south]
tracker: {repository: acme/security}
triage: {mode: suggest}
`

func regionConfig(t *testing.T) string {
	t.Helper()
	config := settings(t, regionSettings)
	writeFiles(t, filepath.Dir(config), map[string]string{
		"organization.md": "Every service is behind a login.",
		"north.md":        "The shop is open to all visitors.",
		"north.json":      `{"made": "2026-12-24", "services": [{"id": "web-public", "repository": "acme/web", "environment": "production", "public": true}]}`,
		"south.md":        "Only our own staff can open the shop here.",
	})
	return config
}

const saysExposure = `,"exposure":[{"region":"north","exposure":"reachable","because":"web-public"},{"region":"south","exposure":"not reachable","because":"nobody knows\u001b[2J why"}]`

func TestTriageShowsTheExposure(t *testing.T) {
	t.Parallel()
	config := regionConfig(t)
	dir := project(t, map[string]string{"package-lock.json": lockfile("1.0.0"), "index.js": "require('left-pad')('x', 3)\n"})
	app, claude := newApp(t), &fakeClaude{answer: saysAffected + saysExposure}
	app.Runner = claude
	contains(t, app.do(ExitOK, "triage", dir, "-c", config, "--repository", "acme/web"), "\n  north: reachable (web-public)\n  south: unknown\n  A second agent looked too")
	contains(t, claude.prompts[0], `"Organization": "Every service is behind a login."`, `"Text": "The shop is open to all visitors."`, `"ID": "web-public"`)

	var answers struct {
		Findings []struct {
			Priority string           `json:"priority"`
			Exposure []map[string]any `json:"exposure"`
		} `json:"findings"`
	}
	text := app.do(ExitOK, "triage", dir, "-c", config, "--repository", "acme/web", "--format", "json")
	if err := json.Unmarshal([]byte(text), &answers); err != nil || len(answers.Findings) != 1 || len(answers.Findings[0].Exposure) != 2 || answers.Findings[0].Priority == "" {
		t.Errorf("%v in:\n%s", err, text)
	}
	contains(t, text, `"region": "north",`, `"exposure": "reachable",`, `"because": "web-public"`)

	// The facts are about a repository of the configuration, not about any folder.
	claude.prompts = nil
	for _, format := range []string{"text", "json"} {
		if text := app.do(ExitOK, "triage", dir, "-c", config, "--format", format); strings.Contains(text, "north") || strings.Contains(text, "exposure") {
			t.Errorf("without a repository, the answer is:\n%s", text)
		}
	}
	if all := strings.Join(claude.prompts, ""); len(claude.prompts) != 4 || strings.Contains(all, "behind a login") || strings.Contains(all, "open to all") {
		t.Errorf("without a repository, the questions are %q", claude.prompts)
	}
}

// The job that wrote the results ran code of the projects. So the job that
// publishes them looks up what they say about regions once more.
func TestAForgedExposureInTheResultsIsNeverShown(t *testing.T) {
	t.Parallel()
	app, hub := newApp(t), githubtest.New(t)
	claude := &fakeClaude{answer: saysAffected + saysExposure}
	app.Runner, app.Endpoints.Clone, app.Endpoints.GitHub = claude, origin(t)+"/", hub.URL()
	app.Getenv = environment(map[string]string{"GITHUB_TOKEN": githubtest.Token, "ANTHROPIC_API_KEY": "test"})
	config := regionConfig(t)
	results := filepath.Join(filepath.Dir(config), "results")
	contains(t, app.do(ExitOK, "run", "-c", config, "-o", results), "The lists of deployments were made on: 2026-12-24 for north.")

	path := filepath.Join(results, "result.json")
	honest := read(t, path)
	var saved map[string]any
	if err := json.Unmarshal([]byte(honest), &saved); err != nil {
		t.Fatal(err)
	}
	found := saved["repositories"].([]any)[0].(map[string]any)["triage"].(map[string]any)["answers"].([]any)[0].(map[string]any)
	if _, asked := found["exposure"]; !asked {
		t.Fatalf("the results have no exposure:\n%s", honest)
	}
	for name, exposure := range map[string]any{
		"another reason":  []any{map[string]any{"region": "north", "exposure": "not reachable", "because": "web-public"}, map[string]any{"region": "evil", "exposure": "reachable", "because": "evil"}},
		"another form":    "evil",
		"other sentences": []any{map[string]any{"region": "north", "exposure": "not reachable", "because": "evil people wrote this sentence"}},
	} {
		found["exposure"] = exposure
		data, err := json.Marshal(saved)
		if err != nil {
			t.Fatal(err)
		}
		writeFiles(t, results, map[string]string{"result.json": string(data)})
		hub.Issues = nil
		app.do(ExitOK, "publish", "-c", config, "-i", results)
		if len(hub.Issues) == 0 {
			t.Fatalf("%s: no issue", name)
		}
		body := hub.Issues[0].Body
		contains(t, body, "### acme/web: affected", "- north: unknown\n- south: unknown\n")
		if strings.Contains(body, "evil") {
			t.Errorf("%s: the issue is\n%s", name, body)
		}
	}
	writeFiles(t, results, map[string]string{"result.json": honest})
	hub.Issues = nil
	app.do(ExitOK, "publish", "-c", config, "-i", results)
	contains(t, hub.Issues[0].Body, "- north: reachable (web-public)\n- south: unknown\n")
}
