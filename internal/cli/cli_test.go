package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/execx"
)

// newApp returns an App whose services know one vulnerability, in left-pad 1.0.0.
func newApp(t *testing.T, stdout, stderr *bytes.Buffer) *App {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/querybatch":
			body := new(bytes.Buffer)
			_, _ = body.ReadFrom(r.Body)
			answer := `{}`
			if strings.Contains(body.String(), `"left-pad"},"version":"1.0.0"`) {
				answer = `{"vulns":[{"id":"GHSA-1"}]}`
			}
			_, _ = w.Write([]byte(`{"results":[` + answer + `]}`))
		case "/v1/vulns/GHSA-1":
			_, _ = w.Write([]byte(`{"id":"GHSA-1","aliases":["CVE-2026-1"],"summary":"Pads the wrong side","database_specific":{"severity":"HIGH"},
				"affected":[{"package":{"ecosystem":"npm","name":"left-pad"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.0.1"}]}]}]}`))
		case "/feed":
			_, _ = w.Write([]byte(`{"items":[{"url":"https://zw.test","title":"x","tags":[]}]}`))
		case "/kev":
			_, _ = w.Write([]byte(`{"vulnerabilities":[{"cveID":"CVE-2026-1","dateAdded":"2026-09-02"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	return &App{
		Stdout: stdout, Stderr: stderr, Getenv: func(string) string { return "" }, Runner: execx.System{},
		Endpoints: Endpoints{
			OSV: server.URL, ZeroWire: server.URL + "/feed", CVE: server.URL + "/cve/", GitHub: server.URL,
			KEV: server.URL + "/kev", EPSS: server.URL + "/epss",
		},
	}
}

func project(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	writeFiles(t, dir, files)
	return dir
}

func writeFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, text := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func lockfile(version string) string {
	return `{"lockfileVersion":3,"packages":{"node_modules/left-pad":{"version":"` + version + `"}}}`
}

func TestCheckExitCodes(t *testing.T) {
	t.Parallel()
	vulnerable := map[string]string{"package-lock.json": lockfile("1.0.0")}
	tests := []struct {
		name  string
		files map[string]string
		args  []string
		want  int
		text  string
	}{
		{"clean", map[string]string{"package-lock.json": lockfile("1.0.1")}, nil, ExitOK, "No known vulnerabilities"},
		{"vulnerable", vulnerable, nil, ExitFindings, "fixed in 1.0.1"},
		{"exploited", vulnerable, nil, ExitFindings, "(exploited) Pads the wrong side"},
		{"without scores", vulnerable, nil, ExitFindings, "not added: epss: "},
		{"below the threshold, but attackers use it", vulnerable, []string{"--fail-on", "critical"}, ExitFindings, "1 of them count"},
		{"below the threshold", map[string]string{
			"package-lock.json": lockfile("1.0.0"),
			"mendwire.yml":      "version: 1\nfail_on: critical\nsources: {kev: false}\n",
		}, nil, ExitOK, "0 of them count"},
		{"unreadable lockfile", map[string]string{"package-lock.json": "{"}, nil, ExitError, "incomplete"},
		{"unreadable but allowed", map[string]string{"package-lock.json": "{"}, []string{"--allow-partial"}, ExitOK, "incomplete"},
		{"accepted in the config", map[string]string{
			"package-lock.json": lockfile("1.0.0"),
			"mendwire.yml":      "version: 1\nignore:\n  - id: GHSA-1\n    reason: not reachable\n",
		}, nil, ExitOK, "1 finding accepted"},
		{"typo in the config", map[string]string{"mendwire.yml": "version: 1\nfail_onn: low\n"}, nil, ExitError, "fail_onn"},
		{"unknown severity", vulnerable, []string{"--fail-on", "severe"}, ExitError, "--fail-on"},
		{"unknown format", vulnerable, []string{"--format", "xml"}, ExitError, "unknown format"},
		{"bad output", vulnerable, []string{"--output", "sarif"}, ExitError, "FORMAT=PATH"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var stdout, stderr bytes.Buffer
			got := newApp(t, &stdout, &stderr).Run(context.Background(), append([]string{"check", project(t, tt.files)}, tt.args...))
			if text := stdout.String() + stderr.String(); got != tt.want || !strings.Contains(text, tt.text) {
				t.Errorf("exit %d, want %d with %q in:\n%s", got, tt.want, tt.text, text)
			}
		})
	}
}

func TestCheckAgainstABaseline(t *testing.T) {
	t.Parallel()
	clean, vulnerable := project(t, map[string]string{"package-lock.json": lockfile("1.0.1")}), project(t, map[string]string{"package-lock.json": lockfile("1.0.0")})
	broken := project(t, map[string]string{"package-lock.json": "{"})
	for name, tt := range map[string]struct {
		args []string
		want int
		text string
	}{
		"added":           {[]string{vulnerable, "--baseline", clean}, ExitFindings, "Found 1 vulnerability"},
		"was there":       {[]string{vulnerable, "--baseline", vulnerable}, ExitOK, "No new vulnerabilities in 1 component in 1 file.\n1 vulnerability in the baseline too"},
		"removed":         {[]string{clean, "--baseline", vulnerable}, ExitOK, "No known vulnerabilities"},
		"broken baseline": {[]string{clean, "--baseline", broken}, ExitError, "baseline: "},
		"no baseline":     {[]string{clean, "--baseline", filepath.Join(clean, "missing")}, ExitError, "--baseline: "},
		"container":       {[]string{"--rootfs", clean, "--baseline", clean}, ExitError, "does not work with --rootfs"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var stdout, stderr bytes.Buffer
			got := newApp(t, &stdout, &stderr).Run(context.Background(), append([]string{"check"}, tt.args...))
			if text := stdout.String() + stderr.String(); got != tt.want || !strings.Contains(text, tt.text) {
				t.Errorf("exit %d, want %d with %q in:\n%s", got, tt.want, tt.text, text)
			}
		})
	}
}

func TestCheckFailsWhenASourceIsDown(t *testing.T) {
	t.Parallel()
	var stdout, stderr bytes.Buffer
	app := newApp(t, &stdout, &stderr)
	app.Endpoints.OSV += "/missing"
	if got := app.Run(context.Background(), []string{"check", project(t, map[string]string{"package-lock.json": lockfile("1.0.1")})}); got != ExitError {
		t.Errorf("exit %d, want %d:\n%s", got, ExitError, stdout.String())
	}
}

func TestCheckIsIncompleteWithoutTheListOfExploitedVulnerabilities(t *testing.T) {
	t.Parallel()
	const reason = "The check is incomplete because the list of vulnerabilities that attackers use could not be read."
	tests := []struct {
		name    string
		version string
		args    []string
		want    int
		reason  bool
	}{
		{"would pass without the list", "1.0.0", []string{"--fail-on", "critical"}, ExitError, true},
		{"fails anyway", "1.0.0", nil, ExitError, true},
		{"allowed", "1.0.0", []string{"--fail-on", "critical", "--allow-partial"}, ExitOK, true},
		{"allowed, and it fails anyway", "1.0.0", []string{"--allow-partial"}, ExitFindings, true},
		{"markdown", "1.0.0", []string{"--fail-on", "critical", "--format", "markdown"}, ExitError, true},
		{"nothing to look up", "1.0.1", nil, ExitOK, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var stdout, stderr bytes.Buffer
			app := newApp(t, &stdout, &stderr)
			app.Endpoints.KEV += "/missing"
			dir := project(t, map[string]string{"package-lock.json": lockfile(tt.version)})
			got := app.Run(context.Background(), append([]string{"check", dir}, tt.args...))
			if got != tt.want || strings.Contains(stdout.String(), reason) != tt.reason {
				t.Errorf("exit %d, want %d, with the reason: %t\n%s%s", got, tt.want, tt.reason, stdout.String(), stderr.String())
			}
			if failed := strings.Contains(stderr.String(), "the check is incomplete: cisa-kev: "); failed != (tt.want == ExitError) {
				t.Errorf("stderr = %q", stderr.String())
			}
		})
	}
}

func TestCheckIsCompleteWithoutScores(t *testing.T) {
	t.Parallel()
	for config, want := range map[string]int{
		"version: 1\nfail_on: critical\n":                        ExitFindings, // the list names it
		"version: 1\nfail_on: critical\nsources: {kev: false}\n": ExitOK,
	} {
		var stdout, stderr bytes.Buffer
		app := newApp(t, &stdout, &stderr) // its /epss answers 404
		dir := project(t, map[string]string{"package-lock.json": lockfile("1.0.0"), "mendwire.yml": config})
		got := app.Run(context.Background(), []string{"check", dir})
		if text := stdout.String() + stderr.String(); got != want || !strings.Contains(text, "not added: epss: ") || strings.Contains(text, "incomplete") {
			t.Errorf("exit %d, want %d and no word of an incomplete check:\n%s", got, want, text)
		}
	}
}

// trivyReport has the vulnerability that the services know, and one more.
const trivyReport = `{"SchemaVersion":2,"Results":[{"Target":"package-lock.json","Class":"lang-pkgs","Type":"npm","Vulnerabilities":[
	{"VulnerabilityID":"CVE-2026-1","VendorIDs":["GHSA-1"],"PkgName":"left-pad","InstalledVersion":"1.0.0","FixedVersion":"1.0.1","Severity":"HIGH"},
	{"VulnerabilityID":"CVE-2026-2","PkgName":"right-pad","InstalledVersion":"2.0.0","Severity":"LOW"}]}]}`

func TestCheckReadsATrivyReport(t *testing.T) {
	t.Parallel()
	dir := project(t, map[string]string{"package-lock.json": lockfile("1.0.0"), "trivy.json": trivyReport, "old.json": `{"SchemaVersion":1}`})

	var stdout, stderr bytes.Buffer
	newApp(t, &stdout, &stderr).Run(context.Background(), []string{"check", dir, "--format", "json", "--trivy-report", filepath.Join(dir, "trivy.json")})
	var result struct {
		Findings []struct {
			Component struct{ Name string }
			Advisory  struct{ Sources []string }
		}
	}
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatalf("%v\n%s%s", err, stdout.String(), stderr.String())
	}
	if len(result.Findings) != 2 || result.Findings[0].Component.Name != "left-pad" || strings.Join(result.Findings[0].Advisory.Sources, ",") != "osv,trivy" {
		t.Errorf("both reports of left-pad must merge, and right-pad stay: %+v", result.Findings)
	}

	for _, name := range []string{"old.json", "missing.json"} {
		stdout.Reset()
		stderr.Reset()
		if got := newApp(t, &stdout, &stderr).Run(context.Background(), []string{"check", dir, "--trivy-report", filepath.Join(dir, name)}); got != ExitError {
			t.Errorf("%s: exit %d, want %d", name, got, ExitError)
		}
	}
}

func TestCheckWritesFiles(t *testing.T) {
	t.Parallel()
	var stdout, stderr bytes.Buffer
	sarif := filepath.Join(t.TempDir(), "out.sarif")
	dir := project(t, map[string]string{"package-lock.json": lockfile("1.0.0")})
	newApp(t, &stdout, &stderr).Run(context.Background(), []string{"check", dir, "-o", "sarif=" + sarif})
	if data, err := os.ReadFile(sarif); err != nil || !strings.Contains(string(data), `"ruleId": "CVE-2026-1"`) {
		t.Errorf("sarif file: %v\n%s", err, data)
	}
}

func TestConfigValidateAndVersion(t *testing.T) {
	t.Parallel()
	var stdout, stderr bytes.Buffer
	dir := project(t, map[string]string{"mendwire.yml": "version: 1\nrepositories:\n  - name: acme/web\n"})
	app := newApp(t, &stdout, &stderr)
	if got := app.Run(context.Background(), []string{"config", "validate", filepath.Join(dir, "mendwire.yml")}); got != ExitOK || !strings.Contains(stdout.String(), "Mode: report, repositories: 1") {
		t.Errorf("exit %d: %s%s", got, stdout.String(), stderr.String())
	}
	// Homebrew and Chocolatey expect --version.
	for _, argument := range []string{"version", "--version"} {
		stdout.Reset()
		if got := app.Run(context.Background(), []string{argument}); got != ExitOK || !strings.HasPrefix(stdout.String(), "mendwire ") {
			t.Errorf("%s: exit %d: %s", argument, got, stdout.String())
		}
	}
}
