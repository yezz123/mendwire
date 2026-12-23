package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/githubtest"
)

const leaked = "sk-live-4eC39HqLyjWDarjtT1zdp7dc"

// fakeDocker answers like the scanners, but never hides the secret, as if the
// option for that did not work.
type fakeDocker struct {
	fakeNPM
	trivy  string
	clean  bool
	broken bool // Gitleaks fails, and its message has the secret
}

func (f *fakeDocker) Run(ctx context.Context, command execx.Command) (string, error) {
	line := command.String()
	if command.Name != "docker" {
		return f.fakeNPM.Run(ctx, command)
	}
	report := "[]"
	switch {
	case strings.Contains(line, "docker rm"):
		return "", nil
	case strings.Contains(line, "--download-db-only"):
		return "", nil
	case strings.Contains(line, "/trivy:"):
		if f.trivy == "" {
			return "FATAL no database", errors.New("docker: exit status 1")
		}
		report = f.trivy
	case f.broken && strings.Contains(line, "/gitleaks:"):
		return "FATAL cannot read " + leaked, errors.New("docker: exit status 1")
	case f.clean:
	case strings.Contains(line, "/gitleaks:"):
		report = fmt.Sprintf(`[{"RuleID":"stripe-access-token","Description":%[1]q,"File":"/src/index.js","StartLine":1,"Match":%[1]q,"Secret":%[1]q}]`, leaked)
	case strings.Contains(line, "/zizmor:"):
		report = fmt.Sprintf(`[{"ident":"artipacked","desc":"credential persistence","url":"https://docs.zizmor.sh/audits/#artipacked","determinations":{"severity":"High"},
			"locations":[{"symbolic":{"key":{"Local":{"verbatim_path":"/src/.github/workflows/ci.yml"}},"kind":"Primary","annotation":%[1]q},"concrete":{"location":{"start_point":{"row":4}},"feature":%[1]q}}]}]`, leaked)
	}
	_, err := io.WriteString(command.Stdout, report)
	return "", err
}

const cleanTrivy = `{"SchemaVersion":2,"Results":[]}`

// Everything Mendwire writes is searched for the secret that a scanner found.
func TestASecretIsNeverPrinted(t *testing.T) {
	t.Parallel()
	var stdout, stderr bytes.Buffer
	app := newApp(t, &stdout, &stderr)
	tools := &fakeDocker{trivy: `{"SchemaVersion":2,"Results":[{"Target":"package-lock.json","Class":"lang-pkgs","Type":"npm","Vulnerabilities":[
		{"VulnerabilityID":"CVE-2026-7777","PkgName":"left-pad","InstalledVersion":"1.0.0","FixedVersion":"1.0.1","Title":"Only Trivy knows this","Severity":"CRITICAL"}]}]}`}
	app.Runner = tools
	app.Endpoints.Clone = origin(t) + "/"
	hub := githubtest.New(t)
	app.Endpoints.GitHub = hub.URL()
	dir := project(t, map[string]string{
		"mendwire.yml": "version: 1\nmode: pull-request\nsources: {vendor: false}\nrepositories:\n  - {name: acme/web, owner: sam}\ntracker: {repository: acme/security}\nscanners: {trivy: true, gitleaks: true, zizmor: true}\n",
	})
	settings, results, summary := filepath.Join(dir, "mendwire.yml"), filepath.Join(dir, "results"), filepath.Join(dir, "summary.md")
	var printed strings.Builder
	do := func(want int, args ...string) string {
		t.Helper()
		stdout.Reset()
		stderr.Reset()
		if got := app.Run(context.Background(), append(args, "--config", settings)); got != want {
			t.Fatalf("%v: exit %d, want %d\n%s%s", args, got, want, stdout.String(), stderr.String())
		}
		printed.WriteString(stdout.String() + stderr.String())
		return stdout.String() + stderr.String()
	}
	reader := func(name string) string { return map[string]string{readTokenVariable: githubtest.Token}[name] }
	writer := func(name string) string { return map[string]string{writeTokenVariable: githubtest.Token}[name] }

	app.Getenv = reader
	text := do(ExitOK, "run", "--output", results, "--summary", summary)
	for _, want := range []string{"gitleaks/stripe-access-token", "[zizmor/artipacked](https://docs.zizmor.sh/audits/#artipacked)", "| `left-pad` | `1.0.1` | fixed |"} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in:\n%s", want, text)
		}
	}
	app.Getenv = writer
	do(ExitOK, "publish", "--input", results)
	titles := map[string]*githubtest.Issue{}
	for _, issue := range hub.Issues {
		titles[issue.Title] = issue
	}
	secrets, workflows := titles["Leaked secrets in acme/web (critical)"], titles["Unsafe workflows in acme/web (high)"]
	if secrets == nil || workflows == nil || titles["CVE-2026-7777 in left-pad (critical)"] == nil {
		t.Fatalf("issues: %v", titles)
	}
	if !strings.Contains(secrets.Body, "index.js#L1)") || !strings.Contains(secrets.Body, "Revoke it") || len(secrets.Assignees) != 1 {
		t.Errorf("assignees %v, issue:\n%s", secrets.Assignees, secrets.Body)
	}
	if text := do(ExitOK, "digest"); !strings.Contains(text, "Leaked secrets in acme/web") {
		t.Errorf("digest:\n%s", text)
	}

	// A tool that fails closes nothing, and the run says that it is incomplete.
	tools.trivy, tools.broken = "", true
	app.Getenv = reader
	if text := do(ExitError, "run", "--output", results); !strings.Contains(text, "trivy could not run") || !strings.Contains(text, "could not fully check: acme/web") {
		t.Errorf("run printed:\n%s", text)
	}
	app.Getenv = writer
	do(ExitOK, "publish", "--input", results)
	if titles["CVE-2026-7777 in left-pad (critical)"].State != "open" || secrets.State != "open" {
		t.Errorf("states: %s and %s", titles["CVE-2026-7777 in left-pad (critical)"].State, secrets.State)
	}

	written := []string{printed.String()}
	for _, issue := range hub.Issues {
		written = append(written, issue.Title, issue.Body)
	}
	for _, pull := range hub.Pulls {
		written = append(written, pull.Title, pull.Body)
	}
	for _, folder := range []string{results, dir} {
		files, _ := filepath.Glob(filepath.Join(folder, "*"))
		for _, name := range files {
			if data, err := os.ReadFile(name); err == nil {
				written = append(written, string(data))
			}
		}
	}
	for _, text := range written {
		if strings.Contains(text, leaked) {
			t.Errorf("the secret is in:\n%s", text)
		}
	}

	tools.trivy, tools.broken, tools.clean = cleanTrivy, false, true
	app.Getenv = reader
	do(ExitOK, "run", "--output", results)
	app.Getenv = writer
	do(ExitOK, "publish", "--input", results)
	if secrets.State != "closed" || workflows.State != "closed" {
		t.Errorf("states: %s and %s", secrets.State, workflows.State)
	}
}
