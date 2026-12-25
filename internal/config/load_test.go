package config

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/model"
)

func TestDiscover(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	config, path, err := Discover(dir)
	if err != nil || path != "" || config.FailOn != "high" {
		t.Errorf("without a file: %+v, %q, %v", config, path, err)
	}
	file := filepath.Join(dir, ".mendwire.yml")
	if err := os.WriteFile(file, []byte("version: 1\nfail_on: low\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	config, path, err = Discover(dir)
	if err != nil || path != file || config.Threshold() != model.SeverityLow {
		t.Errorf("with a file: %+v, %q, %v", config, path, err)
	}
}

func TestParseKeepsDefaultsForMissingValues(t *testing.T) {
	t.Parallel()
	got, err := Parse("mendwire.yml", []byte(`
version: 1
mode: pull-request
sources:
  vendor: false
watch:
  - repository: acme/sdk
    ecosystem: npm
    packages: ["@acme/*"]
limits:
  test_timeout: 90s
repositories:
  - name: acme/shop
    test: ["go test ./..."]
agent:
  enabled: true
  attempts: 1
ignore:
  - id: CVE-2026-1000
    reason: Not reachable
    until: 2027-01-31
`))
	if err != nil {
		t.Fatal(err)
	}
	if got.Mode != ModePullRequest || !got.Sources.OSV || !got.Sources.ZeroWire || got.Sources.Vendor || !got.Sources.KEV || !got.Sources.EPSS {
		t.Errorf("mode or sources are wrong: %+v", got)
	}
	if got.Limits.TestTimeout != 90*time.Second || got.Limits.PullRequests != 5 {
		t.Errorf("limits = %+v", got.Limits)
	}
	if want := time.Date(2027, 1, 31, 0, 0, 0, 0, time.UTC); !got.Ignore[0].Until.Equal(want) {
		t.Errorf("until = %v", got.Ignore[0].Until)
	}
	if want := []Watch{{"acme/sdk", "npm", []string{"@acme/*"}}}; !reflect.DeepEqual(got.Watch, want) {
		t.Errorf("watch = %+v", got.Watch)
	}
	if want := (Agent{Enabled: true, Model: "claude-sonnet-5-6", Attempts: 1, MaxBudgetUSD: 2, Timeout: 15 * time.Minute, ReviewRounds: 3}); !reflect.DeepEqual(got.Agent, want) {
		t.Errorf("agent = %+v", got.Agent)
	}
}

func TestParseRejectsMistakes(t *testing.T) {
	t.Parallel()
	const revoked = "version: 1\nmode: pull-request\nscanners: {gitleaks: true}\nrepositories: [{name: acme/web}]\nrevoked:\n"
	tests := map[string]struct{ text, want string }{
		"unknown key":          {"version: 1\nfail_onn: low\n", "fail_onn"},
		"unknown mode":         {"version: 1\nmode: merge\n", "mode must be"},
		"bad threshold":        {"version: 1\nfail_on: urgent\n", "fail_on must be"},
		"bad repository":       {"version: 1\nrepositories: [{name: shop}]\n", "owner/name"},
		"path in repository":   {"version: 1\nrepositories: [{name: ../etc/passwd}]\n", "owner/name"},
		"two short codes":      {"version: 1\nrepositories: [{name: sam_acme_eu/tool}]\n", "owner/name"},
		"no short code":        {"version: 1\nrepositories: [{name: sam_/tool}]\n", "owner/name"},
		"duplicate":            {"version: 1\nrepositories: [{name: a/b}, {name: a/b}]\n", "listed twice"},
		"same for GitHub":      {"version: 1\nrepositories: [{name: acme/web}, {name: Acme/Web}]\n", "repositories[1]: Acme/Web is listed twice"},
		"ignore reason":        {"version: 1\nignore: [{id: CVE-2026-1}]\n", "reason is required"},
		"blank reason":         {"version: 1\nignore: [{id: CVE-2026-1, reason: ' '}]\n", "reason is required"},
		"blank id":             {"version: 1\nignore: [{id: ' ', reason: x}]\n", "id is required"},
		"package of a rule":    {"version: 1\nignore: [{id: zizmor/artipacked, package: docs, reason: x}]\n", "ignore[0]: package only works for a vulnerability"},
		"repairs alone":        {"version: 1\nscanners: {fix_workflows: true}\n", "scanners.fix_workflows needs zizmor: true"},
		"code alone":           {"version: 1\nscanners: {fix_code: true}\n", "scanners.fix_code needs opengrep: true"},
		"code, two runs":       {"version: 1\nscanners: {opengrep: true, fix_code: true}\nagent: {enabled: true}\ntriage: {mode: suggest}\nlimits: {agent_runs: 1}\n", "scanners.fix_code needs limits.agent_runs of 2"},
		"revoked elsewhere":    {revoked + "  - {repository: acme/api, path: src/pay.js, line: 3, commit: cccccccccccccccccccccccccccccccccccccccc, variable: PAY_KEY}\n", "revoked[0]: repository must be one of repositories"},
		"revoked anywhere":     {revoked + "  - {repository: acme/web, path: ./src/pay.js, line: 3, commit: cccccccccccccccccccccccccccccccccccccccc, variable: PAY_KEY}\n", "revoked[0]: path must be a file"},
		"revoked folder":       {revoked + "  - {repository: acme/web, path: src/, line: 3, commit: cccccccccccccccccccccccccccccccccccccccc, variable: PAY_KEY}\n", "revoked[0]: path must be a file"},
		"revoked over lines":   {revoked + "  - {repository: acme/web, path: \"a\\nb.js\", line: 3, commit: cccccccccccccccccccccccccccccccccccccccc, variable: PAY_KEY}\n", "revoked[0]: path must be a file"},
		"revoked without line": {revoked + "  - {repository: acme/web, path: src/pay.js, commit: cccccccccccccccccccccccccccccccccccccccc, variable: PAY_KEY}\n", "revoked[0]: line is required"},
		"revoked sometime":     {revoked + "  - {repository: acme/web, path: src/pay.js, line: 3, commit: main, variable: PAY_KEY}\n", "revoked[0]: commit must be the whole hash"},
		"revoked twice":        {revoked + "  - {repository: acme/web, path: src/pay.js, line: 3, commit: cccccccccccccccccccccccccccccccccccccccc, variable: PAY_KEY}\n  - {repository: Acme/Web, path: src/pay.js, line: 3, commit: cccccccccccccccccccccccccccccccccccccccc, variable: PAY_KEY_2}\n", "revoked[1]: this place is listed twice"},
		"path of a rule":       {"version: 1\nignore: [{id: zizmor/artipacked, path: ./docs/a.yml, reason: x}]\n", `ignore[0]: path must look like docs/a.yml, without ./ at the start, not "./docs/a.yml"`},
		"excluded path":        {"version: 1\nexclude_paths: [docs, ./examples]\n", `exclude_paths[1] must look like docs/a.yml, without ./ at the start, not "./examples"`},
		"excluded root":        {"version: 1\nexclude_paths: [./]\n", `exclude_paths[0] must look like docs/a.yml`},
		"Windows path":         {"version: 1\nexclude_paths: ['docs\\a.yml']\n", `exclude_paths[0] must look like docs/a.yml, without ./ at the start, not "docs\\a.yml"`},
		"excluded elsewhere":   {"version: 1\nrepositories: [{name: a/b, exclude_paths: [/examples]}]\n", `repositories[0].exclude_paths[0] must look like docs/a.yml`},
		"bad date":             {"version: 1\nignore: [{id: CVE-2026-1, reason: x, until: soon}]\n", "not a date"},
		"wrong version":        {"version: 2\n", "version must be 1"},
		"no version":           {"fail_on: critical\n", `mendwire.yml: version is required: add "version: 1"`},
		"empty file":           {"", `mendwire.yml is empty: add at least "version: 1"`},
		"only a comment":       {"---\n# version: 1\n", `mendwire.yml is empty: add at least "version: 1"`},
		"second document":      {"version: 1\n---\nfail_on: low\n", "more than one YAML document, and only the first is read; remove the --- or ... in the middle"},
		"after an empty one":   {"version: 1\n---\n# nothing here\n--- {fail_on: low}\n", "more than one YAML document"},
		"after the end":        {"version: 1\n...\nfail_on: low\n", "more than one YAML document"},
		"first one is empty":   {"---\n---\nversion: 1\nfail_on: low\n", "more than one YAML document"},
		"watch repository":     {"version: 1\nwatch: [{repository: sdk, ecosystem: npm, packages: [ui]}]\n", "watch[0]: repository must look like owner/name"},
		"watch ecosystem":      {"version: 1\nwatch: [{repository: a/b, ecosystem: pypi, packages: [ui]}]\n", `watch[0]: ecosystem must be one of npm, PyPI, Go, crates.io, RubyGems, Packagist, not "pypi"`},
		"watch packages":       {"version: 1\nwatch: [{repository: a/b, ecosystem: npm}]\n", "watch[0]: packages is required"},
		"watch package name":   {"version: 1\nwatch: [{repository: a/b, ecosystem: npm, packages: [ui, ' ']}]\n", "watch[0]: packages has an empty name"},
		"agent model":          {"version: 1\nagent: {enabled: true, model: acme/m}\n", `agent.model: "acme/m" has the unknown provider`},
		"agent attempts":       {"version: 1\nagent: {enabled: true, attempts: 0}\n", "agent.attempts must be"},
		"agent budget":         {"version: 1\nagent: {enabled: true, max_budget_usd: 0}\n", "agent.max_budget_usd must be"},
		"agent timeout":        {"version: 1\nagent: {enabled: true, timeout: 0s}\n", "agent.timeout must be"},
		"agent review rounds":  {"version: 1\nagent: {enabled: true, review_rounds: 21}\n", "agent.review_rounds must be between 0 and 20"},
		"negative rounds":      {"version: 1\nagent: {enabled: true, review_rounds: -1}\n", "agent.review_rounds must be between 0 and 20"},
		"triage model":         {"version: 1\ntriage: {mode: 'off', model: acme/m}\n", `triage.model: "acme/m" has the unknown provider`},
		"empty test":           {"version: 1\nrepositories: [{name: a/b, test: [npm ci, ' ']}]\n", "repositories[0].test[1] runs nothing"},
		"forgotten test":       {"version: 1\nrepositories: [{name: a/b, test: [~]}]\n", "repositories[0].test[0] runs nothing"},
		"test is a comment":    {"version: 1\nrepositories: [{name: a/b, test: [\"# npm test\\n\\n  # later\"]}]\n", "repositories[0].test[0] runs nothing"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := Parse("mendwire.yml", []byte(tt.text))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want one mentioning %q", err, tt.want)
			}
		})
	}
}

// Somebody can put a key into the file by mistake. It must not get into a log.
func TestMistakesAreNamedWithoutTheirLine(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]string{
		"providers:\n  - {name: acme, api_key: sk-secret}": `3:18: unknown field "api_key"`,
		"triage: {max_budget_usd: sk-secret}":              "2:26: this must be a number",
		"# ours\r\ntriage: {max_budget_usd: sk-secret}":    "3:26: this must be a number",
		"limits:\n  parallel: sk-secret":                   "3:13: this must be a whole number",
		"sources: {kev: sk-secret}":                        "2:16: this must be true or false",
		"agent: {timeout: 5}":                              "2:18: this must be a time such as 20m",
		"mode: [sk-secret]":                                "2:7: this must be a text",
		"providers: sk-secret":                             "2:12: this must be a list",
		"tracker: sk-secret":                               "2:10: this must be a group of settings",
		"mode: report\nmode: sk-secret":                    `3:1: mapping key "mode" already defined at [2:1]`,
		"agent: {model: 'sk-secret}":                       "2:16: could not find end character of single-quoted text",
	} {
		_, err := Parse("mendwire.yml", []byte("version: 1\n"+text+"\n"))
		if got := fmt.Sprint(err); got != "mendwire.yml:"+want {
			t.Errorf("%s:\n%s\nwant mendwire.yml:%s", text, got, want)
		}
	}
}

func TestParseAccepts(t *testing.T) {
	t.Parallel()
	for name, text := range map[string]string{
		"what is off":         "version: 1\nagent: {enabled: false, attempts: 0, max_budget_usd: 0, timeout: 0s}\ntriage: {mode: 'off', max_budget_usd: 0, max_question_usd: 0, timeout: 0s}\n",
		"test with a comment": "version: 1\nrepositories: [{name: a/b, test: [\"# all tests\\nnpm test\"]}]\n",
		"managed users":       "version: 1\nrepositories: [{name: sam_acme/tool, owner: kim-lee_acme}]\n",
		"patterns for paths":  "version: 1\nexclude_paths: [examples/, 'docs/**', '**/testdata', '*.lock', .github/old.yml]\n",
		"document markers":    "%YAML 1.2\n# settings\n---\nversion: 1\n...\n---\n# the end\n",
		"a byte order mark":   "\ufeffversion: 1\n", // as some editors on Windows save it
		"marker in a text":    "version: 1\nignore:\n  - id: CVE-2026-1\n    reason: |\n      ---\n      Not reachable\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := Parse("mendwire.yml", []byte(text)); err != nil {
				t.Error(err)
			}
		})
	}
}

func TestNotes(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "central")
	write := func(name, text string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	write("notes/web.md", "Only staff can reach it.\n")
	write("notes/long.md", strings.Repeat("x", maxNotes+1))
	write("../outside.md", "secret")
	cfg, err := Load(write("mendwire.yml", "version: 1\nrepositories: [{name: a/web, notes: notes/web.md}, {name: a/api}]\n"))
	if err != nil || cfg.Repositories[0].Facts != "Only staff can reach it." || cfg.Repositories[1].Facts != "" {
		t.Errorf("repositories = %+v, %v", cfg.Repositories, err)
	}
	for _, name := range []string{"notes/gone.md", "notes/long.md", "../outside.md"} {
		if _, err := Load(write("mendwire.yml", "version: 1\nrepositories: [{name: a/web, notes: "+name+"}]\n")); err == nil || !strings.Contains(err.Error(), "repositories[0]: notes: ") {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestTheAnswersFileMustBeBesideTheConfiguration(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "central")
	write := func(name, text string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	write("answers/web.yml", "cases: []\n")
	write("../outside.yml", "cases: []\n")
	const eval = "eval: {max_budget_usd: {weekly: 1, monthly: 5, change: 1}, arms: [single]}\n"
	cfg, err := Load(write("mendwire.yml", "version: 1\nrepositories: [{name: a/web, answers: answers/web.yml}]\n"+eval))
	if err != nil || cfg.Repositories[0].Answers != "answers/web.yml" {
		t.Errorf("repositories = %+v, %v", cfg.Repositories, err)
	}
	for _, name := range []string{"answers/gone.yml", "../outside.yml", "/etc/hosts"} {
		if _, err := Load(write("mendwire.yml", "version: 1\nrepositories: [{name: a/web, answers: "+name+"}]\n"+eval)); err == nil || !strings.Contains(err.Error(), "repositories[0]: answers: ") {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

// FuzzSecondDocument looks for a file that hides a second document. Only the
// first one counts, so its settings would have no effect.
func FuzzSecondDocument(f *testing.F) {
	f.Add("version: 1\n")
	f.Add("--- # start\nversion: 1\n...\n# end")
	f.Add("version: 1\nignore:\n- id: a\n  reason: |\n    ---\n    text")
	f.Fuzz(func(t *testing.T, text string) {
		if _, err := Parse("mendwire.yml", []byte(text)); err != nil {
			return
		}
		if _, err := Parse("mendwire.yml", []byte(text+"\n---\nfail_on: low\n")); err == nil {
			t.Errorf("a second document goes unnoticed after %q", text)
		}
	})
}

// Somebody could write the secret itself into any field, and the log of a run keeps
// what an error says.
func TestAnErrorDoesNotQuoteARevokedSecret(t *testing.T) {
	t.Parallel()
	const secret = "Zx81-not-a-real-secret" // gitleaks:allow
	entry := map[string]string{"repository": "acme/web", "path": "src/pay.js", "line": "3", "commit": strings.Repeat("c", 40), "variable": "PAY_KEY"}
	for name := range entry {
		var text strings.Builder
		text.WriteString("version: 1\nmode: pull-request\nscanners: {gitleaks: true}\nrepositories: [{name: acme/web}]\nrevoked:\n  - {")
		for other, value := range entry {
			if other == name {
				value = secret
				if name == "path" {
					value = "/" + secret
				}
			}
			text.WriteString(other + ": " + value + ", ")
		}
		if _, err := Parse("mendwire.yml", []byte(text.String()+"}\n")); err == nil || strings.Contains(err.Error(), secret) {
			t.Errorf("%s: error = %v", name, err)
		}
	}
}

func TestRevokedSecretsNeedPullRequestsAndGitleaks(t *testing.T) {
	t.Parallel()
	const text = "version: 1\nmode: pull-request\nscanners: {gitleaks: true}\nrepositories: [{name: acme/web}, {name: acme/api}]\nrevoked:\n" +
		"  - {repository: acme/web, path: src/pay.js, line: 3, commit: cccccccccccccccccccccccccccccccccccccccc, variable: PAY_KEY}\n"
	cfg, err := Parse("mendwire.yml", []byte(text))
	if err != nil {
		t.Fatal(err)
	}
	want := Revoked{Repository: "acme/web", Path: "src/pay.js", Line: 3, Commit: strings.Repeat("c", 40), Variable: "PAY_KEY"}
	if got := cfg.RevokedIn("Acme/Web"); len(got) != 1 || got[0] != want || len(cfg.RevokedIn("acme/api")) != 0 {
		t.Errorf("revoked = %+v", got)
	}
	if cfg.Mode = ModeReport; cfg.RevokedIn("acme/web") != nil {
		t.Error("a report changes code")
	}
	if _, err := Parse("mendwire.yml", []byte(strings.Replace(text, "gitleaks: true", "zizmor: true", 1))); err == nil || !strings.Contains(err.Error(), "revoked needs scanners.gitleaks") {
		t.Errorf("error = %v", err)
	}
	// Somebody could put the secret itself there.
	if _, err := Parse("mendwire.yml", []byte(strings.Replace(text, "PAY_KEY", "sk-not-a-real-one", 1))); err == nil || !strings.Contains(err.Error(), "variable must be a name") || strings.Contains(err.Error(), "sk-not") {
		t.Errorf("error = %v", err)
	}
}
