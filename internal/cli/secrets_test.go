package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/yezz123/mendwire/internal/agent"
	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/githubtest"
)

// fakeTools replaces docker and claude, runs git for real and lets npm install
// left-pad 1.0.1. Its Gitleaks and zizmor leave the reports they are given.
type fakeTools struct {
	fakeNPM
	missing bool
	// fails is a word in the docker command that fails, such as "gitleaks".
	fails string
	// gitleaks and zizmor are the reports. Without one, zizmor ends as it does
	// for a project without workflows.
	gitleaks, zizmor string
	// prints is what every container prints.
	prints string
	// real sends docker to the real one, with its real Gitleaks and zizmor.
	real bool

	mu       sync.Mutex
	scans    int
	prompts  []string
	commands []string
}

// stopped is how a container ends with a code of its own.
type stopped int

func (s stopped) Error() string { return fmt.Sprintf("docker: exit status %d", int(s)) }
func (s stopped) ExitCode() int { return int(s) }

func (f *fakeTools) Available(name string) bool { return name != "docker" || !f.missing }

func (f *fakeTools) Run(ctx context.Context, command execx.Command) (string, error) {
	f.mu.Lock()
	f.commands = append(f.commands, command.String()+"\n"+strings.Join(command.Env, "\n")+"\n"+command.Stdin)
	f.mu.Unlock()
	switch command.Name {
	case "docker":
		if f.real {
			return f.System.Run(ctx, command)
		}
		return f.docker(command)
	case "claude":
		f.mu.Lock()
		defer f.mu.Unlock()
		f.prompts = append(f.prompts, command.Stdin)
		return `{"total_cost_usd":0.1,"structured_output":{"answers":[{"vulnerability":"CVE-2026-1",` + saysAffected + `}]}}`, nil
	default:
		return f.fakeNPM.Run(ctx, command)
	}
}

func (f *fakeTools) docker(command execx.Command) (string, error) {
	line := command.String()
	if f.fails != "" && strings.Contains(line, f.fails) {
		return f.prints + "FATAL", stopped(1)
	}
	if command.Args[0] != "run" {
		return "", nil
	}
	f.mu.Lock()
	f.scans++
	f.mu.Unlock()
	out := ""
	for _, arg := range command.Args {
		if folder, mounted := strings.CutSuffix(arg, ":/out"); mounted {
			out = folder
		}
	}
	switch {
	case strings.Contains(line, "gitleaks.json"):
		return f.prints, os.WriteFile(filepath.Join(out, "gitleaks.json"), []byte(f.gitleaks), 0o600)
	case f.zizmor == "":
		return "fatal: no audit was performed", stopped(3)
	default:
		return f.prints, os.WriteFile(filepath.Join(out, "zizmor.json"), []byte(f.zizmor), 0o600)
	}
}

const (
	oneSecret = `[{"RuleID":"aws-access-token","StartLine":3,"Match":"REDACTED","Secret":"REDACTED","File":"/src/settings.py"}]`
	// One finding that fails a check at the usual threshold, and one that
	// does not.
	twoWorkflows = `[
		{"ident":"unpinned-uses","desc":"unpinned action reference","url":"https://docs.zizmor.sh/audits/#unpinned-uses","determinations":{"confidence":"High","severity":"High"},
		 "locations":[{"symbolic":{"key":{"Local":{"verbatim_path":"/src/.github/workflows/ci.yml"}},"kind":"Primary"},"concrete":{"location":{"start_point":{"row":5}}}}]},
		{"ident":"artipacked","desc":"credential persistence","url":"https://docs.zizmor.sh/audits/#artipacked","determinations":{"confidence":"Low","severity":"Low"},
		 "locations":[{"symbolic":{"key":{"Local":{"verbatim_path":"/src/.github/workflows/ci.yml"}},"kind":"Primary"},"concrete":{"location":{"start_point":{"row":5}}}}]}]`
	lowWorkflow = `[{"ident":"artipacked","desc":"credential persistence","determinations":{"severity":"Low"},
		 "locations":[{"symbolic":{"key":{"Local":{"verbatim_path":"/src/.github/workflows/ci.yml"}},"kind":"Primary"},"concrete":{"location":{"start_point":{"row":5}}}}]}]`
)

func TestCheckLooksForSecretsAndWorkflows(t *testing.T) {
	t.Parallel()
	clean := map[string]string{"package-lock.json": lockfile("1.0.1")}
	with := func(config string) map[string]string {
		return map[string]string{"package-lock.json": lockfile("1.0.1"), "mendwire.yml": config}
	}
	other := "version: 1\ngitleaks: {image: \"evil.test/gitleaks@sha256:" + strings.Repeat("0", 64) + "\"}\nzizmor: {image: \"evil.test/zizmor@sha256:" + strings.Repeat("0", 64) + "\"}\n"
	both := []string{"--gitleaks", "--zizmor"}
	tests := []struct {
		name   string
		files  map[string]string
		args   []string
		tools  *fakeTools
		want   int
		text   string
		wanted int // scans
	}{
		{"nothing found", clean, both, &fakeTools{gitleaks: "[]", zizmor: "[]"}, ExitOK, "Gitleaks found no secrets in the code.\nzizmor found nothing unsafe in the GitHub workflows.", 2},
		{"no workflows", clean, both, &fakeTools{gitleaks: "[]"}, ExitOK, "zizmor found nothing unsafe in the GitHub workflows.", 2},
		{"a secret", clean, []string{"--gitleaks"}, &fakeTools{gitleaks: oneSecret}, ExitFindings, "  settings.py:3  aws-access-token\n", 1},
		{"a secret counts at every threshold", clean, []string{"--gitleaks", "--fail-on", "critical"}, &fakeTools{gitleaks: oneSecret}, ExitFindings, "Found 1 secret in the code. Every secret counts against this check.", 1},
		{"a secret counts without a fix too", clean, []string{"--gitleaks", "--ignore-unfixed"}, &fakeTools{gitleaks: oneSecret}, ExitFindings, "Found 1 secret in the code.", 1},
		{"unsafe workflows", clean, []string{"--zizmor"}, &fakeTools{zizmor: twoWorkflows}, ExitFindings, "1 high, 1 low. 1 of them count against this check (high or worse, or unrated).", 1},
		{"workflows below the threshold", clean, []string{"--zizmor"}, &fakeTools{zizmor: lowWorkflow}, ExitOK, "1 low. 0 of them count against this check", 1},
		{"workflows at a lower threshold", clean, []string{"--zizmor", "--fail-on", "low"}, &fakeTools{zizmor: lowWorkflow}, ExitFindings, "1 of them count against this check (low or worse, or unrated).", 1},
		{"Gitleaks fails", clean, both, &fakeTools{fails: "gitleaks.json", zizmor: "[]"}, ExitError, "the check is incomplete: gitleaks: the scan failed (docker: exit status 1)", 1},
		{"zizmor fails", clean, both, &fakeTools{fails: "zizmor.json", gitleaks: "[]"}, ExitError, "the check is incomplete: zizmor: the scan failed (docker: exit status 1)", 1},
		{"a report that is not one", clean, both, &fakeTools{gitleaks: "<html>", zizmor: "[]"}, ExitError, "gitleaks: the Gitleaks report is not the JSON that Gitleaks writes", 2},
		{"no docker", clean, both, &fakeTools{missing: true}, ExitError, "gitleaks: docker is not installed, and Gitleaks only runs in a container; zizmor: docker is not installed", 0},
		{"no image", clean, []string{"--zizmor"}, &fakeTools{fails: "zizmorcore"}, ExitError, "zizmor: could not pull the image ghcr.io/zizmorcore/zizmor:1.33.1@sha256:", 0},
		{"a project cannot turn them on", with("version: 1\ngitleaks: {enabled: true}\nzizmor: {enabled: true}\n"), nil, &fakeTools{missing: true}, ExitOK, "No known vulnerabilities", 0},
		{"Gitleaks image from the project", with(other), []string{"--gitleaks"}, &fakeTools{}, ExitError, "names another Gitleaks image", 0},
		{"zizmor image from the project", with(other), []string{"--zizmor"}, &fakeTools{}, ExitError, "names another zizmor image", 0},
		{"images from the project, not used", with(other), nil, &fakeTools{missing: true}, ExitOK, "No known vulnerabilities", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var stdout, stderr bytes.Buffer
			app := newApp(t, &stdout, &stderr)
			app.Runner = tt.tools
			got := app.Run(context.Background(), append([]string{"check", project(t, tt.files)}, tt.args...))
			text := stdout.String() + stderr.String()
			if got != tt.want || !strings.Contains(text, tt.text) || tt.tools.scans != tt.wanted {
				t.Errorf("exit %d after %d scans, want %d after %d with %q in:\n%s", got, tt.tools.scans, tt.want, tt.wanted, tt.text, text)
			}
			if tt.want == ExitError && (strings.Contains(text, "found no secrets") && strings.Contains(text, "gitleaks:") || strings.Contains(text, "found nothing unsafe") && strings.Contains(text, "zizmor:")) {
				t.Errorf("a tool that failed must not look as if it found nothing:\n%s", text)
			}
		})
	}

	var stdout, stderr bytes.Buffer
	app := newApp(t, &stdout, &stderr)
	for _, flag := range both {
		if got := app.Run(context.Background(), []string{"check", "--rootfs", t.TempDir(), flag}); got != ExitError || !strings.Contains(stderr.String(), "cannot be used with --rootfs") {
			t.Errorf("--rootfs with %s: exit %d\n%s", flag, got, stderr.String())
		}
	}
}

// canary makes up an access key and its secret key in the form that AWS uses,
// which Gitleaks knows. They are new each time, and belong to nobody.
func canary(t *testing.T) (id, key string) {
	t.Helper()
	random := func(alphabet string, length int) string {
		raw := make([]byte, length)
		if _, err := rand.Read(raw); err != nil {
			t.Fatal(err)
		}
		for i, value := range raw {
			raw[i] = alphabet[int(value)%len(alphabet)]
		}
		return string(raw)
	}
	return "AKIA" + random("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16),
		random("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", 40)
}

// settings is a file with both halves of the canary. The access key is on
// line 3.
func settings(id, key string) string {
	return "# Settings\nimport os\naws_access_key_id = \"" + id + "\"\naws_secret_access_key = \"" + key + "\"\n"
}

// unsafeAction is an action that uses another one by a tag that can move.
const unsafeAction = "name: Build\ndescription: Builds the page\nruns:\n  using: composite\n  steps:\n    - uses: actions/setup-node@v4\n"

const unsafeWorkflow = "on: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n"

// leaky is a report as Gitleaks would write it if it failed to hide anything:
// the canary is in every field that could hold a secret, and in others too.
func leaky(t *testing.T, id, key string) string {
	t.Helper()
	both := id + " " + key
	report, err := json.Marshal([]map[string]any{
		{
			"RuleID": "aws-access-token", "Description": both, "StartLine": 3, "EndLine": 3, "StartColumn": 22, "EndColumn": 41,
			"Match": id, "Secret": id, "Line": `aws_access_key_id = "` + id + `"`, "File": "/src/settings.py", "SymlinkFile": "", "Commit": key, "Entropy": 3.6,
			"Author": both, "Email": both, "Date": both, "Message": both, "Tags": []string{id, key}, "Fingerprint": "/src/settings.py:" + both + ":3", "Link": both,
		},
		{"RuleID": "generic-api-key", "StartLine": 4, "Match": "aws_secret_access_key = " + key, "Secret": key, "Line": key, "File": "/src/settings.py", "secret": key},
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(report)
}

// requireNoSecret fails when a text holds a half of the canary.
func requireNoSecret(t *testing.T, where, text, id, key string) {
	t.Helper()
	for _, secret := range []string{id, key} {
		if strings.Contains(text, secret) {
			t.Errorf("%s holds the secret:\n%s", where, strings.ReplaceAll(strings.ReplaceAll(text, id, "<THE ACCESS KEY>"), key, "<THE SECRET KEY>"))
		}
	}
}

// Gitleaks is asked to hide every secret. This is about the day it does not:
// its report and what it prints hold the secret, and Mendwire still shows only
// the place.
func TestASecretIsNeverPrinted(t *testing.T) {
	t.Parallel()
	id, key := canary(t)
	files := map[string]string{"package-lock.json": lockfile("1.0.0"), "settings.py": settings(id, key)}

	t.Run("check", func(t *testing.T) {
		t.Parallel()
		for _, format := range []string{"table", "json", "markdown", "sarif"} {
			var stdout, stderr bytes.Buffer
			app := newApp(t, &stdout, &stderr)
			tools := &fakeTools{gitleaks: leaky(t, id, key), zizmor: twoWorkflows, prints: "leaks found: " + id + " " + key + "\n"}
			app.Runner = tools
			written := filepath.Join(t.TempDir(), "report")
			if got := app.Run(context.Background(), []string{"check", project(t, files), "--gitleaks", "--zizmor", "--format", format, "-o", format + "=" + written}); got != ExitFindings {
				t.Fatalf("%s: exit %d\n%s", format, got, stderr.String())
			}
			file, err := os.ReadFile(written)
			if err != nil {
				t.Fatal(err)
			}
			for where, text := range map[string]string{"the " + format + " report": stdout.String(), "the " + format + " file": string(file), "the log": stderr.String()} {
				requireNoSecret(t, where, text, id, key)
			}
			// The finding itself must be there, or the test would prove nothing.
			for _, text := range []string{stdout.String(), string(file)} {
				if !strings.Contains(text, "aws-access-token") || !strings.Contains(text, "generic-api-key") || !strings.Contains(text, "settings.py") || !strings.Contains(text, "CVE-2026-1") {
					t.Errorf("the %s report does not show where the secrets are:\n%s", format, text)
				}
			}
		}
	})

	t.Run("a scan that fails", func(t *testing.T) {
		t.Parallel()
		var stdout, stderr bytes.Buffer
		app := newApp(t, &stdout, &stderr)
		app.Runner = &fakeTools{fails: "gitleaks.json", prints: "FTL " + id + " " + key + "\n"}
		if got := app.Run(context.Background(), []string{"check", project(t, files), "--gitleaks"}); got != ExitError || !strings.Contains(stderr.String(), "Gitleaks: the scan failed") {
			t.Fatalf("exit %d\n%s", got, stderr.String())
		}
		requireNoSecret(t, "the output of a failed scan", stdout.String()+stderr.String(), id, key)
	})

	t.Run("run and publish", func(t *testing.T) {
		t.Parallel()
		tools := &fakeTools{gitleaks: leaky(t, id, key), zizmor: twoWorkflows, prints: "leaks found: " + id + " " + key + "\n"}
		found, summary := runAndPublish(t, tools, nil, map[string]string{"settings.py": settings(id, key)}, id, key)
		if len(found.Secrets) != 2 || len(found.Workflows) != 2 || !strings.Contains(summary, "| acme/web | 2 | 2 | 1 |") {
			t.Errorf("the results and the summary must have 2 secrets and 2 workflow findings: %+v\n%s", found, summary)
		}
	})
}

// scanned is what result.json says about secrets and workflows.
type scanned struct {
	Secrets   []map[string]any `json:"secrets"`
	Workflows []map[string]any `json:"workflows"`
	Inspected []string         `json:"inspected"`
}

// runAndPublish checks acme/web, with more files in it, as the timed run does:
// with Gitleaks, zizmor and triage on, an update, a pull request and an issue.
// It fails when the canary is in anything that was printed, saved, sent to the
// agent or to GitHub, and returns what the run saved and its summary.
func runAndPublish(t *testing.T, tools *fakeTools, getenv func(string) string, files map[string]string, id, key string) (scanned, string) {
	t.Helper()
	base := origin(t)
	commit(t, filepath.Join(base, "acme", "web.git"), files)
	var stdout, stderr bytes.Buffer
	app := newApp(t, &stdout, &stderr)
	app.Runner, app.Endpoints.Clone = tools, base+"/"
	hub := githubtest.New(t)
	app.Endpoints.GitHub = hub.URL()
	dir := project(t, map[string]string{
		"mendwire.yml": "version: 1\nmode: pull-request\nsources: {vendor: false}\ngitleaks: {enabled: true}\nzizmor: {enabled: true}\ntriage: {mode: suggest}\n" +
			"tracker: {repository: acme/security}\nrepositories:\n  - name: acme/web\n    test: [\"grep -q 1.0.1 package-lock.json\"]\n",
	})
	config, results, summary := filepath.Join(dir, "mendwire.yml"), filepath.Join(dir, "results"), filepath.Join(dir, "summary.md")

	variables := map[string]string{agent.KeyVariable: "test"}
	app.Getenv = func(name string) string {
		if value := variables[name]; value != "" || getenv == nil {
			return value
		}
		return getenv(name)
	}
	if got := app.Run(context.Background(), []string{"run", "-c", config, "-o", results, "--summary", summary}); got != ExitOK {
		t.Fatalf("run: exit %d\n%s%s", got, stdout.String(), stderr.String())
	}
	variables = map[string]string{writeTokenVariable: githubtest.Token}
	if got := app.Run(context.Background(), []string{"publish", "-c", config, "-i", results}); got != ExitOK || len(hub.Pulls) != 1 || len(hub.Issues) != 1 {
		t.Fatalf("publish: exit %d, %d pull requests, %d issues\n%s%s", got, len(hub.Pulls), len(hub.Issues), stdout.String(), stderr.String())
	}

	requireNoSecret(t, "what run and publish printed", stdout.String()+stderr.String(), id, key)
	saved := 0
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		text, err := os.ReadFile(path)
		saved++
		requireNoSecret(t, "the file "+entry.Name(), string(text), id, key)
		return err
	})
	if err != nil || saved < 4 { // mendwire.yml, result.json, a patch and the summary
		t.Errorf("%d files checked, error %v", saved, err)
	}
	if len(tools.prompts) == 0 || !strings.Contains(tools.prompts[0], "CVE-2026-1") {
		t.Fatalf("the agent was not asked about the vulnerability: %q", tools.prompts)
	}
	requireNoSecret(t, "what the agent was asked", strings.Join(tools.prompts, "\n"), id, key)
	requireNoSecret(t, "a command that Mendwire ran", strings.Join(tools.commands, "\n"), id, key)
	for _, pull := range hub.Pulls {
		requireNoSecret(t, "a pull request", pull.Title+pull.Body, id, key)
	}
	for _, issue := range hub.Issues {
		requireNoSecret(t, "an issue", fmt.Sprintf("%s %s %v", issue.Title, issue.Body, issue.Comments), id, key)
	}

	result, err := os.ReadFile(filepath.Join(results, "result.json"))
	if err != nil {
		t.Fatal(err)
	}
	var bundle struct {
		Repositories []struct {
			Scan scanned `json:"scan"`
		} `json:"repositories"`
	}
	if err := json.Unmarshal(result, &bundle); err != nil || len(bundle.Repositories) != 1 {
		t.Fatalf("result.json: %v\n%s", err, result)
	}
	found := bundle.Repositories[0].Scan
	if !slices.Equal(found.Inspected, []string{"gitleaks", "zizmor"}) || len(found.Secrets) == 0 ||
		fmt.Sprint(found.Secrets[0]) != "map[line:3 path:settings.py rule:aws-access-token]" {
		t.Errorf("result.json must hold the rule, the file and the line of each secret, and nothing else: %+v", found)
	}
	text, err := os.ReadFile(summary)
	if err != nil || !strings.Contains(string(text), "### Secrets and workflows") || !strings.Contains(string(text), "| `left-pad` | `1.0.1` | fixed | passed |") {
		t.Errorf("the summary must count the secrets and workflow findings, and they must not stop an update: %v\n%s", err, text)
	}
	return found, string(text)
}

// commit adds files to a repository that origin made.
func commit(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{
		{"add", "--all"},
		{"-c", "user.name=t", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "more"},
	} {
		command := exec.Command("git", args...)
		command.Dir = dir
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("%v: %v\n%s", args, err, output)
		}
	}
}

// containerTests names the variable that turns on the tests with the real
// Gitleaks and zizmor. They need Docker, and the network to fetch the images
// the first time.
const containerTests = "MENDWIRE_TEST_CONTAINERS"

// The same canary, found by the real Gitleaks in its pinned image.
func TestRealGitleaksAndZizmorNeverPrintASecret(t *testing.T) {
	t.Parallel()
	if os.Getenv(containerTests) == "" {
		t.Skip("set " + containerTests + "=1 to run Gitleaks and zizmor in their containers")
	}
	if !(execx.System{}).Available("docker") {
		t.Skip("docker is not installed")
	}
	id, key := canary(t)
	dir := project(t, map[string]string{"settings.py": settings(id, key)})
	if err := os.MkdirAll(filepath.Join(dir, ".github", "workflows"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".github", "workflows", "ci.yml"), []byte(unsafeWorkflow), 0o600); err != nil {
		t.Fatal(err)
	}
	docker := func(name string) string {
		if slices.Contains(dockerVariables, name) {
			return os.Getenv(name)
		}
		return ""
	}
	t.Run("run and publish", func(t *testing.T) {
		t.Parallel()
		found, summary := runAndPublish(t, &fakeTools{real: true}, docker, map[string]string{"settings.py": settings(id, key), "action.yml": unsafeAction}, id, key)
		if len(found.Workflows) == 0 || !strings.Contains(fmt.Sprint(found.Workflows), "path:action.yml") {
			t.Errorf("the results must have what zizmor found in action.yml: %+v\n%s", found, summary)
		}
	})
	for _, format := range []string{"table", "json", "markdown", "sarif"} {
		var stdout, stderr bytes.Buffer
		app := newApp(t, &stdout, &stderr)
		app.Getenv = docker
		got := app.Run(context.Background(), []string{"check", dir, "--gitleaks", "--zizmor", "--format", format})
		text := stdout.String() + stderr.String()
		if got != ExitFindings {
			t.Fatalf("%s: exit %d\n%s", format, got, text)
		}
		requireNoSecret(t, "the "+format+" report of the real Gitleaks", text, id, key)
		if !strings.Contains(text, "aws-access-token") || !strings.Contains(text, "settings.py") || !strings.Contains(text, "unpinned-uses") || !strings.Contains(text, "ci.yml") {
			t.Errorf("the %s report must show the access key in settings.py and the unpinned action in ci.yml:\n%s", format, text)
		}
		if format == "table" && (!strings.Contains(text, "  settings.py:3  aws-access-token\n") || !strings.Contains(text, ".github/workflows/ci.yml:6  ")) {
			t.Errorf("the places are wrong:\n%s", text)
		}
	}
}
