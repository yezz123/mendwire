package cli

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/githubtest"
)

// fakeNPM runs git for real and lets npm always install left-pad 1.0.1.
type fakeNPM struct{ execx.System }

func (fakeNPM) Available(string) bool { return true }

func (f fakeNPM) Run(ctx context.Context, command execx.Command) (string, error) {
	if command.Name != "npm" {
		return f.System.Run(ctx, command)
	}
	return "", os.WriteFile(filepath.Join(command.Dir, "package-lock.json"), []byte(lockfile("1.0.1")), 0o600)
}

// origin creates acme/web with a vulnerable lockfile and returns the folder
// that holds it, in the layout of a Git host.
func origin(t *testing.T) string {
	t.Helper()
	base := t.TempDir()
	dir := filepath.Join(base, "acme", "web.git")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"package.json": `{"dependencies":{"left-pad":"^1.0.0"}}`, "package-lock.json": lockfile("1.0.0"), "index.js": "require('left-pad')('x', 3)\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{
		{"init", "--quiet", "--initial-branch", "main"},
		{"add", "--all"},
		{"-c", "user.name=t", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "first"},
	} {
		command := exec.Command("git", args...)
		command.Dir = dir
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("%v: %v\n%s", args, err, output)
		}
	}
	return base
}

func TestRunPublishDigest(t *testing.T) {
	t.Parallel()
	var stdout, stderr bytes.Buffer
	app := newApp(t, &stdout, &stderr)
	app.Runner = fakeNPM{}
	app.Endpoints.Clone = origin(t) + "/"
	hub := githubtest.New(t)
	settings := filepath.Join(project(t, map[string]string{
		"mendwire.yml": "version: 1\nmode: pull-request\nsources: {vendor: false}\nrepositories:\n  - name: acme/web\n    test: [\"grep -q 1.0.1 package-lock.json\"]\ntracker: {repository: acme/security}\n",
	}), "mendwire.yml")
	results := filepath.Join(t.TempDir(), "results")

	do := func(want int, args ...string) string {
		t.Helper()
		stdout.Reset()
		stderr.Reset()
		if got := app.Run(context.Background(), append(args, "--config", settings)); got != want {
			t.Fatalf("%v: exit %d, want %d\n%s%s", args, got, want, stdout.String(), stderr.String())
		}
		return stdout.String() + stderr.String()
	}

	if text := do(ExitOK, "run", "--output", results); !strings.Contains(text, "| `left-pad` | `1.0.1` | fixed | passed |") {
		t.Errorf("run printed:\n%s", text)
	}
	if text := do(ExitError, "publish", "--input", results); !strings.Contains(text, "MENDWIRE_WRITE_TOKEN is not set") || !strings.Contains(text, "no token for the issues") {
		t.Errorf("publish without a token printed:\n%s", text)
	}

	app.Getenv = func(name string) string { return map[string]string{writeTokenVariable: githubtest.Token}[name] }
	if text := do(ExitError, "run", "--output", results); !strings.Contains(text, "keep the write token in the publish job") {
		t.Errorf("run with a write token printed:\n%s", text)
	}
	app.Endpoints.GitHub = hub.URL()
	do(ExitOK, "publish", "--input", results)
	if len(hub.Pulls) != 1 || !strings.Contains(hub.Pulls[0].Body, "Tests pass with this update. They failed without it.") {
		t.Fatalf("pull requests: %+v", hub.Pulls)
	}
	if len(hub.Issues) != 1 || !strings.Contains(hub.Issues[0].Body, hub.Pulls[0].URL) {
		t.Fatalf("issues: %+v", hub.Issues)
	}

	// The next day, the open pull request is left alone and keeps its place in
	// the tracking issue.
	app.Getenv = func(name string) string { return map[string]string{readTokenVariable: githubtest.Token}[name] }
	if text := do(ExitOK, "run", "--output", results, "--memory", filepath.Join(results, "memory.json")); !strings.Contains(text, "| `left-pad` | `1.0.1` | a pull request is open | |") {
		t.Errorf("the second run printed:\n%s", text)
	}
	app.Getenv = func(name string) string { return map[string]string{writeTokenVariable: githubtest.Token}[name] }
	head, body := hub.Pulls[0].Head.SHA, hub.Issues[0].Body
	if text := do(ExitOK, "publish", "--input", results); !strings.Contains(text, "left-pad: unchanged "+hub.Pulls[0].URL) {
		t.Errorf("the second publish printed:\n%s", text)
	}
	if len(hub.Pulls) != 1 || hub.Pulls[0].Head.SHA != head || hub.Issues[0].Body != body {
		t.Error("the second run changed something")
	}

	if text := do(ExitOK, "digest"); !strings.Contains(text, "| Waiting for a review | 1 |") {
		t.Errorf("digest:\n%s", text)
	}
	if do(ExitOK, "digest", "--post"); len(hub.Issues) != 2 {
		t.Errorf("%d issues after posting the digest", len(hub.Issues))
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
		{"another repository", map[string]string{"GITHUB_TOKEN": githubtest.Token, hereVariable: "acme/web"}, ExitError, "no token for the issues in acme/security"},
		{"another repository, personal token", map[string]string{"GITHUB_TOKEN": "wrong", hereVariable: "acme/web", writeTokenVariable: githubtest.Token}, ExitOK, "1 created"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var stdout, stderr bytes.Buffer
			app := newApp(t, &stdout, &stderr)
			app.Endpoints.Clone = origin(t) + "/"
			hub := githubtest.New(t)
			settings := filepath.Join(project(t, map[string]string{
				"mendwire.yml": "version: 1\nsources: {vendor: false}\nrepositories:\n  - name: acme/web\ntracker: {repository: acme/security}\n",
			}), "mendwire.yml")
			results := filepath.Join(t.TempDir(), "results")
			if got := app.Run(context.Background(), []string{"run", "-c", settings, "-o", results}); got != ExitOK {
				t.Fatalf("run: exit %d\n%s", got, stderr.String())
			}
			app.Endpoints.GitHub = hub.URL()
			app.Getenv = func(name string) string { return tt.env[name] }
			got := app.Run(context.Background(), []string{"publish", "-c", settings, "-i", results})
			if text := stdout.String() + stderr.String(); got != tt.want || !strings.Contains(text, tt.text) || len(hub.Pulls) != 0 {
				t.Errorf("exit %d, want %d with %q in:\n%s", got, tt.want, tt.text, text)
			}
		})
	}
}

func TestResultsCannotAddRepositories(t *testing.T) {
	t.Parallel()
	var stdout, stderr bytes.Buffer
	app := newApp(t, &stdout, &stderr)
	hub := githubtest.New(t)
	app.Endpoints.GitHub = hub.URL()
	app.Getenv = func(name string) string { return map[string]string{"GITHUB_TOKEN": githubtest.Token}[name] }
	dir := project(t, map[string]string{
		"mendwire.yml": "version: 1\nrepositories:\n  - name: acme/web\ntracker: {repository: acme/security}\n",
		"result.json":  `{"version":1,"repositories":[{"name":"evil/repo"}]}`,
	})
	got := app.Run(context.Background(), []string{"publish", "-c", filepath.Join(dir, "mendwire.yml"), "-i", dir})
	if got != ExitError || !strings.Contains(stderr.String(), "evil/repo, which is not in the configuration") || hub.Writes != 0 {
		t.Errorf("exit %d, %d writes\n%s", got, hub.Writes, stderr.String())
	}
}

func TestReportModeWritesNothing(t *testing.T) {
	t.Parallel()
	var stdout, stderr bytes.Buffer
	app := newApp(t, &stdout, &stderr)
	app.Endpoints.Clone = origin(t) + "/"
	settings := filepath.Join(project(t, map[string]string{"mendwire.yml": "version: 1\nsources: {vendor: false}\nrepositories:\n  - name: acme/web\n"}), "mendwire.yml")
	results := filepath.Join(t.TempDir(), "results")
	if got := app.Run(context.Background(), []string{"run", "-c", settings, "-o", results}); got != ExitOK || !strings.Contains(stdout.String(), "fixed in `1.0.1`") {
		t.Fatalf("run: exit %d\n%s%s", got, stdout.String(), stderr.String())
	}
	if got := app.Run(context.Background(), []string{"publish", "-c", settings, "-i", results}); got != ExitOK || !strings.Contains(stdout.String(), "Nothing to publish") {
		t.Errorf("publish: exit %d\n%s%s", got, stdout.String(), stderr.String())
	}
}

func TestFix(t *testing.T) {
	t.Parallel()
	var stdout, stderr bytes.Buffer
	app := newApp(t, &stdout, &stderr)
	app.Runner = fakeNPM{}
	dir := filepath.Join(origin(t), "acme", "web.git")
	lock := filepath.Join(dir, "package-lock.json")
	if got := app.Run(context.Background(), []string{"fix", dir, "--dry-run"}); got != ExitOK || !strings.Contains(stdout.String(), "left-pad: 1.0.0, needs 1.0.1 or later") {
		t.Errorf("dry run: exit %d\n%s%s", got, stdout.String(), stderr.String())
	}
	if data, _ := os.ReadFile(lock); string(data) != lockfile("1.0.0") {
		t.Error("the dry run changed the lockfile")
	}
	if got := app.Run(context.Background(), []string{"fix", dir}); got != ExitOK || !strings.Contains(stdout.String(), "fixed, now 1.0.1: 1 resolved, 0 left, 0 new") {
		t.Errorf("fix: exit %d\n%s%s", got, stdout.String(), stderr.String())
	}
	if data, _ := os.ReadFile(lock); string(data) != lockfile("1.0.1") {
		t.Errorf("lockfile = %s", data)
	}
}
