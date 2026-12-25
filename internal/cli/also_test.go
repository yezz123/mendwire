package cli

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/gittest"
	"github.com/yezz123/mendwire/internal/scanner"
)

// readingDocker answers like the scanners about the files that it is given. In
// its reports, it repeats every secret as often as the real tools can.
type readingDocker struct {
	localTools
	broken string // the tool that cannot start
}

func (d readingDocker) Available(string) bool { return true }

func (d readingDocker) Run(ctx context.Context, command execx.Command) (string, error) {
	if command.Name != "docker" {
		return d.localTools.Run(ctx, command)
	}
	line := command.String()
	switch {
	case d.broken != "" && strings.Contains(line, "/"+d.broken+":"):
		return "docker: Error response from daemon: no space left\n", errors.New("docker: exit status 125")
	case strings.Contains(line, "docker rm"):
		return "", nil
	case strings.HasPrefix(line, "docker build "):
		_, err := io.WriteString(command.Stdout, codeImage+"\n")
		return "", err
	}
	mount := command.Args[slices.Index(command.Args, "--mount")+1]
	dir := strings.TrimSuffix(strings.TrimPrefix(mount, `type=bind,"source=`), `",target=/src,readonly`)
	if _, err := os.Stat(filepath.Join(dir, "unreadable")); err == nil {
		return "docker: Error response from daemon: no such folder\n", errors.New("docker: exit status 125")
	}
	report := []any{}
	each := func(marker string, add func(file, text string, line int)) error {
		return filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() || strings.Contains(path, "/.git/") {
				return err
			}
			data, err := os.ReadFile(path)
			for i, text := range strings.Split(string(data), "\n") {
				if name, _ := filepath.Rel(dir, path); strings.Contains(text, marker) {
					add("/src/"+filepath.ToSlash(name), text, i+1)
				}
			}
			return err
		})
	}
	var err error
	switch {
	case strings.Contains(line, "/gitleaks:"):
		err = each("sk-live-", func(file, text string, line int) {
			report = append(report, map[string]any{
				"RuleID": "stripe-access-token", "File": file, "StartLine": line, "EndLine": line, "Description": text, "Match": text, "Secret": text, "Message": text, "Fingerprint": text,
			})
		})
	case strings.Contains(line, codeImage+" scan "):
		err = each("db.query(", func(file, text string, line int) {
			report = append(report, map[string]any{"check_id": "javascript-sql-injection", "path": file, "start": map[string]int{"line": line}, "extra": map[string]string{"lines": text, "message": text}})
		})
		failures := []any{}
		if _, err := os.Stat(filepath.Join(dir, "large")); err == nil && strings.Contains(line, " --enable-interfile ") {
			failures = append(failures, map[string]any{"level": "warn", "type": "Out of memory", "message": leaked})
		}
		data, _ := json.Marshal(map[string]any{"results": report, "errors": failures, "paths": map[string]any{}})
		_, _ = command.Stdout.Write(data)
		return "", err
	case strings.Contains(line, "/zizmor:"):
		err = each("uses: ", func(file, _ string, _ int) {
			var audit any
			_ = json.Unmarshal([]byte(strings.NewReplacer("FILE", file, "SECRET", leaked).Replace(`{"ident":"unpinned-uses","desc":"unpinned action reference","url":"https://docs.zizmor.sh/audits/#unpinned-uses","determinations":{"severity":"High"},
				"locations":[{"symbolic":{"key":{"Local":{"verbatim_path":"FILE"}},"kind":"Primary","annotation":"SECRET"},"concrete":{"location":{"start_point":{"row":0}},"feature":"SECRET"}}]}`)), &audit)
			report = append(report, audit)
		})
	default:
		answer := cleanTrivy
		if _, err := os.Stat(filepath.Join(dir, "main.tf")); err == nil {
			answer = `{"SchemaVersion":2,"Results":[{"Target":"main.tf","Misconfigurations":[{"ID":"AWS-1","Title":"new","Severity":"UNKNOWN","Status":"FAIL"}]}]}`
		}
		_, err = io.WriteString(command.Stdout, answer)
		return "", err
	}
	data, _ := json.Marshal(report)
	_, _ = command.Stdout.Write(data)
	return "", err
}

const (
	unsafeWorkflow = ".github/workflows/ci.yml"
	unpinned       = "on: push\njobs: {a: {runs-on: x, steps: [{uses: a/b@v1}]}}\n"
)

func TestCheckLooksAtTheProjectsOwnFiles(t *testing.T) {
	t.Parallel()
	const settings = "version: 1\nscanners: {gitleaks: true, zizmor: true}\nexclude_paths: [examples]\nignore: [{id: gitleaks/stripe-access-token, path: docs/**, reason: an example}]\n"
	files := map[string]string{
		"package-lock.json": lockfile("1.0.2"), "mendwire.yml": settings, "app/pay.py": "\nkey = '" + leaked + "'\n", unsafeWorkflow: unpinned,
		"app/orders.js": "db.query('SELECT ' + request.query.id)\n", "docs/a.md": leaked, "examples/b.md": leaked, ".gitignore": ".env\n",
	}
	dir := gittest.Repository(t, files)
	writeFiles(t, dir, map[string]string{".env": "KEY=" + leaked + "\n"}) // Git ignores it
	out := t.TempDir()
	outputs := []string{"check", dir}
	for _, format := range []string{"json", "markdown", "sarif"} {
		outputs = append(outputs, "--output", format+"="+filepath.Join(out, format))
	}

	for name, tt := range map[string]struct {
		broken string
		args   []string
		code   int
		wanted []string
		not    string
	}{
		"both": {"", []string{"--also", "secrets,workflows"}, ExitFindings, []string{
			"critical  gitleaks/stripe-access-token  app/pay.py:2 ", "high      zizmor/unpinned-uses          " + unsafeWorkflow + ":1 ",
			"No known vulnerabilities in 1 component in 1 file.", "Found 2 problems in the project's own files: 1 critical, 1 high.",
			"2 of them count against this check (high or worse, or unrated).", "1 problem in the project's own files accepted in the configuration.",
		}, "examples"},
		"a higher limit":   {"", []string{"--also", "workflows", "--fail-on", "critical"}, ExitOK, []string{"Found 1 problem in the project's own files: 1 high.", "0 of them count"}, "gitleaks"},
		"code":             {"", []string{"--also", "code"}, ExitFindings, []string{"high  opengrep/javascript-sql-injection  app/orders.js:1  Input from a request becomes part of an SQL command."}, "db.query"},
		"nothing is there": {"", []string{"--also", "infrastructure"}, ExitOK, []string{"No unsafe server settings in the project's own files."}, "gitleaks"},
		"only when asked":  {"", nil, ExitOK, []string{"No known vulnerabilities"}, "own files"},
		"a tool fails": {"zizmor", []string{"--also", "secrets", "--also", "workflows"}, ExitError, []string{
			"problem: zizmor could not run: docker: exit status 125: docker: Error response from daemon: no space left", "Found 1 problem in the project's own files", "the check is incomplete",
		}, "unpinned"},
		"a tool fails, and that is fine": {"gitleaks", []string{"--also", "secrets,workflows", "--fail-on", "critical", "--allow-partial"}, ExitOK, []string{"gitleaks could not run"}, "No secrets"},
	} {
		app := newApp(t)
		app.Runner = readingDocker{broken: tt.broken}
		text := app.do(tt.code, slices.Concat(outputs, tt.args)...)
		contains(t, text, tt.wanted...)
		if strings.Contains(text, tt.not) {
			t.Errorf("%s: %q is in:\n%s", name, tt.not, text)
		}
		for _, written := range []string{text, read(t, filepath.Join(out, "json")), read(t, filepath.Join(out, "markdown")), read(t, filepath.Join(out, "sarif"))} {
			if strings.Contains(written, leaked) || written == "" {
				t.Errorf("%s: nothing, or the secret, is in:\n%s", name, written)
			}
		}
	}

	app := newApp(t)
	app.Runner, app.Journal = readingDocker{}, t.TempDir()
	app.do(ExitFindings, "check", dir, "--also", "secrets,workflows")
	app.Runner = readingDocker{broken: "zizmor"}
	app.do(ExitError, "check", dir, "--also", "workflows")
	app.do(ExitOK, "check", dir, "--also", "secrets", "--baseline", dir)
	for i, want := range []struct{ looked, files []string }{{[]string{scanner.Gitleaks, scanner.Zizmor}, []string{"app/pay.py", unsafeWorkflow}}, {}, {}} {
		run := journals(t, app)[i]
		var files []string
		for _, found := range run.Weaknesses {
			files = append(files, found.File)
		}
		if got := run.Repositories[0]; !slices.Equal(got.Looked, want.looked) || !slices.Equal(files, want.files) || got.Weaknesses != len(files) || got.Urgent != 0 {
			t.Errorf("%d: the journal has %+v, %q", i, got, files)
		}
	}
	written, _ := filepath.Glob(filepath.Join(app.Journal, "*.jsonl"))
	if len(written) != 3 || filepath.Base(journals(t, app)[0].Repositories[0].Folder) != filepath.Base(dir) {
		t.Errorf("%d journals", len(written))
	}
	for _, name := range written {
		if text := read(t, name); strings.Contains(text, leaked) || text == "" {
			t.Errorf("nothing, or the secret, is in:\n%s", text)
		}
	}

	app = newApp(t)
	app.Runner = readingDocker{}
	// Nobody knows whether the older version has it too.
	contains(t, app.do(ExitError, "check", dir, "--also", "secrets", "--baseline", project(t, map[string]string{"unreadable": ""})),
		"problem: baseline: gitleaks could not run", "Found 1 problem in the project's own files")
	contains(t, app.do(ExitFindings, "check", project(t, map[string]string{"main.tf": ""}), "--also", "infrastructure", "--fail-on", "critical"),
		"1 unknown.", "1 of them counts against this check (critical or worse, or unrated).")
	contains(t, app.do(ExitOK, "check", project(t, map[string]string{"large": ""}), "--also", "code"),
		"note: Opengrep could not follow all input from file to file\n", "No unsafe code in the project's own files.")
	contains(t, app.do(ExitError, "check", "--rootfs", dir, "--also", "secrets"), "--also is about the files of a project")
	contains(t, app.do(ExitError, "check", dir, "--also", "secret"), `--also: there is no check for "secret"`)
}

func TestCheckListsTheUseOfAI(t *testing.T) {
	t.Parallel()
	dir := gittest.Repository(t, map[string]string{
		"package-lock.json": lockfile("1.0.1"), "mendwire.yml": "version: 1\nexclude_paths: [examples]\n", ".gitignore": "local.py\n",
		"app/chat.ts": "import OpenAI from 'openai'\n", "examples/a.py": "import anthropic\n",
		".mcp.json": `{"mcpServers": {"files": {"command": "npx", "args": ["-y", "@acme/files"], "env": {"KEY": "` + leaked + `"}}}}`,
	})
	writeFiles(t, dir, map[string]string{"local.py": "import cohere\n"}) // Git ignores it
	written := filepath.Join(t.TempDir(), "json")
	text := newApp(t).do(ExitOK, "check", dir, "--ai", "--output", "json="+written)
	contains(t, text, "What this project uses AI for", "OpenAI  app/chat.ts:1", "starts npx @acme/files, in any version", "No known vulnerabilities in 1 component")
	for _, output := range []string{text, read(t, written)} {
		if strings.Contains(output, leaked) || strings.Contains(output, "Anthropic") || strings.Contains(output, "Cohere") {
			t.Errorf("a secret, or a file that is no part of the project, is in:\n%s", output)
		}
	}
	contains(t, read(t, written), `"kind": "tool server"`, `"any_version": true`)
	if text := newApp(t).do(ExitOK, "check", dir); strings.Contains(text, "OpenAI") {
		t.Errorf("nobody asked for the list:\n%s", text)
	}

	broken := project(t, map[string]string{"package-lock.json": lockfile("1.0.1"), ".mcp.json": "{" + leaked})
	text = newApp(t).do(ExitError, "check", broken, "--ai")
	contains(t, text, ".mcp.json: it could not be read as JSON", "incomplete")
	if strings.Contains(text, leaked) {
		t.Errorf("the secret is in:\n%s", text)
	}
	contains(t, newApp(t).do(ExitError, "check", "--rootfs", dir, "--ai"), "--ai is about the files of a project")
}

func TestActionLooksAtTheProjectsOwnFiles(t *testing.T) {
	t.Parallel()
	origin := gittest.Repository(t, map[string]string{"app/pay.py": "key = '" + leaked + "'\n", unsafeWorkflow: unpinned})
	change := func(branch string, files map[string]string) {
		t.Helper()
		gittest.Git(t, origin, "switch", "--quiet", "--create", branch, "main")
		writeFiles(t, origin, files)
		gittest.Commit(t, origin)
		gittest.Git(t, origin, "switch", "--quiet", "--create", branch+"-merged", "main")
		gittest.Git(t, origin, "merge", "--quiet", "--no-ff", "--message", "merge", branch)
	}
	gittest.Git(t, origin, "branch", "--move", "main")
	change("moves", map[string]string{"app/pay.py": "\n\n  key = '" + leaked + "'\n", unsafeWorkflow: strings.Replace(unpinned, "v1", "v2", 1)})
	change("adds", map[string]string{"app/new.py": "key = 'sk-live-another'\n"})
	change("replaces", map[string]string{"app/pay.py": "key = 'sk-live-another'\n"})

	for branch, want := range map[string]struct {
		result, failing, own string
		log                  string
	}{
		"moves":    {"passed", "0", "0", "2 problems in the project's own files in the baseline too"},
		"adds":     {"failed", "1", "1", "app/new.py:1"},
		"replaces": {"failed", "1", "1", "Found 1 new problem in the project's own files: 1 critical."},
	} {
		dir := filepath.Join(t.TempDir(), "clone")
		gittest.Git(t, origin, "clone", "--quiet", "--depth", "2", "--branch", branch+"-merged", "file://"+filepath.ToSlash(origin), dir)
		event := map[string]string{"GITHUB_REF": "refs/pull/7/merge", "GITHUB_SHA": gittest.Git(t, dir, "rev-parse", "HEAD")}
		got := useActionWith(t, readingDocker{}, event, map[string]string{"directory": dir, "only-new": "true", "also": "secrets,\nworkflows"})
		if got.outputs["result"] != want.result || got.outputs["failing"] != want.failing || got.outputs["own-files"] != want.own || got.outputs["findings"] != "0" {
			t.Errorf("%s: outputs %q", branch, got.outputs)
		}
		contains(t, got.log, want.log)
		for _, written := range []string{got.log, got.summary, read(t, got.outputs["sarif-file"]), read(t, got.outputs["json-file"]), read(t, got.outputs["markdown-file"])} {
			if strings.Contains(written, "sk-live-") || written == "" {
				t.Errorf("%s: nothing, or a secret, is in:\n%s", branch, written)
			}
		}
	}
}
