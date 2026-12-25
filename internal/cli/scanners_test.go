package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/githubtest"
	"github.com/yezz123/mendwire/internal/scanner"
)

const (
	leaked      = "sk-live-4eC39HqLyjWDarjtT1zdp7dc"
	olderCommit = "a8c18f051c765123b82db44302dcd3f739df7208"
	codeImage   = "sha256:5a1e0f2b" // of Opengrep, which Docker builds
)

// fakeDocker answers like the scanners, but never hides the secret, as if the
// option for that did not work.
type fakeDocker struct {
	fakeNPM
	trivy  string
	clean  bool
	broken bool     // Gitleaks fails, and its message has the secret
	file   string   // where Gitleaks finds the secret; index.js without it
	images []string // that were started
}

func (f *fakeDocker) Run(ctx context.Context, command execx.Command) (string, error) {
	line := command.String()
	if command.Name != "docker" {
		return f.fakeNPM.Run(ctx, command)
	}
	for _, arg := range command.Args {
		if strings.Contains(arg, "@sha256:") {
			f.images = append(f.images, arg)
		}
	}
	report := "[]"
	switch {
	case strings.Contains(line, "docker rm"):
		return "", nil
	case strings.Contains(line, "--download-db-only"):
		return "", nil
	case strings.HasPrefix(line, "docker build "):
		report = codeImage + "\n"
	case strings.Contains(line, codeImage+" scan "):
		report = `{"results":[],"errors":[],"paths":{}}`
		if !f.clean {
			report = fmt.Sprintf(`{"results":[{"check_id":"javascript-sql-injection","path":"/src/index.js","start":{"line":3},"extra":{"message":%[1]q,"lines":%[1]q}}],
				"errors":[{"level":"warn","type":"Syntax error","path":"/src/new.js","message":%[1]q}],"paths":{}}`, leaked)
		}
	case strings.Contains(line, " config --cache-dir "):
		report = cleanTrivy
		if !f.clean {
			report = fmt.Sprintf(`{"SchemaVersion":2,"Results":[{"Target":"main.tf","Misconfigurations":[{"ID":"AWS-0092","Title":"public storage","Message":%[1]q,"Severity":"HIGH","Status":"FAIL",
				"CauseMetadata":{"StartLine":7,"Code":{"Lines":[{"Content":%[1]q}]}}}]}]}`, leaked)
		}
	case strings.Contains(line, "/trivy:"):
		if f.trivy == "" {
			return "FATAL no database", errors.New("docker: exit status 1")
		}
		report = f.trivy
	case f.broken && strings.Contains(line, "/gitleaks:"):
		return "FATAL cannot read " + leaked, errors.New("docker: exit status 1")
	case f.clean:
	case strings.Contains(line, " git /src "):
		report = fmt.Sprintf(`[{"RuleID":"private-key","Description":%[1]q,"File":"old.pem","StartLine":2,"Commit":%[2]q,"Match":%[1]q,"Secret":%[1]q,"Message":%[1]q}]`, leaked, olderCommit)
	case strings.Contains(line, "/gitleaks:"):
		report = fmt.Sprintf(`[{"RuleID":"stripe-access-token","Description":%[1]q,"File":"/src/%[2]s","StartLine":1,"Match":%[1]q,"Secret":%[1]q}]`, leaked, cmp.Or(f.file, "index.js"))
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
	app := newApp(t)
	tools := &fakeDocker{trivy: `{"SchemaVersion":2,"Results":[{"Target":"package-lock.json","Class":"lang-pkgs","Type":"npm","Vulnerabilities":[
		{"VulnerabilityID":"CVE-2026-7777","PkgName":"left-pad","InstalledVersion":"1.0.0","FixedVersion":"1.0.1","Title":"Only Trivy knows this","Severity":"CRITICAL"}]}]}`}
	app.Runner, app.Journal = tools, t.TempDir()
	app.Endpoints.Clone = origin(t) + "/"
	hub := githubtest.New(t)
	app.Endpoints.GitHub = hub.URL()
	config := settings(t, "version: 1\nmode: pull-request\nsources: {vendor: false}\nrepositories:\n  - {name: acme/web, owner: sam}\ntracker: {repository: acme/security}\nscanners: {trivy: true, trivy_config: true, gitleaks: true, gitleaks_history: true, zizmor: true, opengrep: true}\n")
	dir := filepath.Dir(config)
	results, summary := filepath.Join(dir, "results"), filepath.Join(dir, "summary.md")
	reader, writer := environment(map[string]string{readTokenVariable: githubtest.Token}), environment(map[string]string{writeTokenVariable: githubtest.Token})
	var printed strings.Builder
	do := func(want int, args ...string) string {
		t.Helper()
		text := app.do(want, append(args, "--config", config)...)
		printed.WriteString(text)
		return text
	}

	app.Getenv = reader
	text := do(ExitOK, "run", "--output", results, "--summary", summary)
	contains(t, text, "gitleaks/stripe-access-token", "[zizmor/artipacked](https://docs.zizmor.sh/audits/#artipacked)", "| `left-pad` | `1.0.1` | fixed |",
		"[opengrep/javascript-sql-injection](https://cwe.mitre.org/data/definitions/89.html): Input from a request becomes part of an SQL command.", "[index.js:3](", "opengrep/unread: this file could not be checked completely | [new.js](")
	app.Getenv = writer
	do(ExitOK, "publish", "--input", results)
	titles := map[string]*githubtest.Issue{}
	for _, issue := range hub.Issues {
		titles[issue.Title] = issue
	}
	secrets, workflows, servers := titles["Leaked secrets in acme/web (critical)"], titles["Unsafe workflows in acme/web (high)"], titles["Unsafe server settings in acme/web (high)"]
	if secrets == nil || workflows == nil || servers == nil || titles["CVE-2026-7777 in left-pad (critical)"] == nil {
		t.Fatalf("issues: %v", titles)
	}
	if !strings.Contains(secrets.Body, "index.js#L1)") || !strings.Contains(secrets.Body, "Revoke it") || len(secrets.Assignees) != 1 {
		t.Errorf("assignees %v, issue:\n%s", secrets.Assignees, secrets.Body)
	}
	old := titles["Secrets in old commits in acme/web (critical)"]
	if old == nil {
		t.Fatalf("issues: %v", titles)
	}
	contains(t, old.Body, "[old.pem:2 in a8c18f0](https://github.com/acme/web/blob/"+olderCommit+"/old.pem#L2)", "no longer in the current files", "- id: \"gitleaks/private-key\"")
	code := titles["Unsafe code in acme/web (high)"]
	if code == nil {
		t.Fatalf("issues: %v", titles)
	}
	contains(t, code.Body, "index.js#L3)", "The code of acme/web has 1 place that can be a mistake.", "- id: \"opengrep/javascript-sql-injection\"")
	contains(t, do(ExitOK, "digest"), "Leaked secrets in acme/web")

	// A tool that fails closes nothing, and the run says that it is incomplete.
	tools.trivy, tools.broken = "", true
	app.Getenv = reader
	contains(t, do(ExitError, "run", "--output", results), "trivy could not run", "could not fully check: acme/web")
	app.Getenv = writer
	do(ExitOK, "publish", "--input", results)
	if titles["CVE-2026-7777 in left-pad (critical)"].State != "open" || secrets.State != "open" {
		t.Errorf("states: %s and %s", titles["CVE-2026-7777 in left-pad (critical)"].State, secrets.State)
	}

	runs := journals(t, app)
	first, last := runs[0], runs[len(runs)-2]
	started := slices.DeleteFunc(slices.Sorted(slices.Values(scanner.OwnFiles)), func(tool string) bool { return tool == scanner.Access })
	if got := first.Repositories[0]; !slices.Equal(slices.Sorted(slices.Values(got.Looked)), started) || got.Weaknesses != 6 || len(first.Weaknesses) != 6 || first.Weaknesses[0].Repository != "acme/web" {
		t.Errorf("the journal has %+v, %+v", got, first.Weaknesses)
	}
	if got := last.Repositories[0]; !slices.Contains(got.Looked, scanner.Zizmor) || slices.Contains(got.Looked, scanner.Gitleaks) || slices.Contains(got.Looked, scanner.GitleaksHistory) {
		t.Errorf("only gitleaks did not look at all files, and the journal has %+v", got)
	}

	written := []string{printed.String()}
	for _, run := range runs {
		written = append(written, read(t, filepath.Join(app.Journal, run.ID+".jsonl")))
	}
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
	if secrets.State != "closed" || old.State != "closed" || workflows.State != "closed" || servers.State != "closed" || code.State != "closed" {
		t.Errorf("states: %s, %s, %s, %s and %s", secrets.State, old.State, workflows.State, servers.State, code.State)
	}
}

// The real Opengrep names a planted mistake, with its file and line, and an entry
// in the configuration accepts it. `make test-rules` runs this.
func TestRealMistakeInTheCode(t *testing.T) {
	t.Parallel()
	if os.Getenv("MENDWIRE_REAL_SCANNERS") == "" {
		t.Skip("run make test-rules")
	}
	app := newApp(t)
	app.Runner = execx.System{}
	app.Endpoints.Clone = repository(t, map[string]string{
		"shop/orders.py":     "from shop import store\nfrom flask import request\n\n\ndef orders():\n    return store.find(request.args['name'])\n",
		"shop/store.py":      "import sqlite3\n\n\ndef find(name):\n    return sqlite3.connect('shop.db').execute(f\"SELECT * FROM orders WHERE name = '{name}'\").fetchall()\n",
		"tests/test_shop.py": "import os\nfrom flask import request\nos.system(request.args['x'])\n",
	}) + "/"
	const text = "version: 1\nmode: report\nsources: {vendor: false}\nrepositories:\n  - name: acme/web\nscanners: {opengrep: true}\n"
	config, results := settings(t, text), t.TempDir()
	report := app.do(ExitOK, "run", "-c", config, "-o", results)
	contains(t, report, "| high | [opengrep/python-sql-injection](https://cwe.mitre.org/data/definitions/89.html): Input from a request becomes part of an SQL command. | [shop/store.py:5](")
	if strings.Contains(report, "test_shop.py") {
		t.Errorf("a test is no mistake:\n%s", report)
	}
	config = settings(t, text+"ignore:\n  - {id: opengrep/python-sql-injection, path: shop/store.py, reason: only for a demo}\n")
	if report := app.do(ExitOK, "run", "-c", config, "-o", results); strings.Contains(report, "| high | [opengrep/") {
		t.Errorf("it was accepted:\n%s", report)
	}
}
