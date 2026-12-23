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
	if want := (Agent{Enabled: true, Model: "claude-sonnet-5-6", Attempts: 1, MaxBudgetUSD: 2, Timeout: 15 * time.Minute}); got.Agent != want {
		t.Errorf("agent = %+v", got.Agent)
	}
}

func TestParseRejectsMistakes(t *testing.T) {
	t.Parallel()
	tests := map[string]struct{ text, want string }{
		"unknown key":        {"version: 1\nfail_onn: low\n", "fail_onn"},
		"unknown mode":       {"version: 1\nmode: merge\n", "mode must be"},
		"bad threshold":      {"version: 1\nfail_on: urgent\n", "fail_on must be"},
		"bad repository":     {"version: 1\nrepositories: [{name: shop}]\n", "owner/name"},
		"path in repository": {"version: 1\nrepositories: [{name: ../etc/passwd}]\n", "owner/name"},
		"two short codes":    {"version: 1\nrepositories: [{name: sam_acme_eu/tool}]\n", "owner/name"},
		"no short code":      {"version: 1\nrepositories: [{name: sam_/tool}]\n", "owner/name"},
		"duplicate":          {"version: 1\nrepositories: [{name: a/b}, {name: a/b}]\n", "listed twice"},
		"same for GitHub":    {"version: 1\nrepositories: [{name: acme/web}, {name: Acme/Web}]\n", "repositories[1]: Acme/Web is listed twice"},
		"ignore reason":      {"version: 1\nignore: [{id: CVE-2026-1}]\n", "reason is required"},
		"blank reason":       {"version: 1\nignore: [{id: CVE-2026-1, reason: ' '}]\n", "reason is required"},
		"blank id":           {"version: 1\nignore: [{id: ' ', reason: x}]\n", "id is required"},
		"package of a rule":  {"version: 1\nignore: [{id: zizmor/artipacked, package: docs, reason: x}]\n", "ignore[0]: package only works for a vulnerability"},
		"path of a rule":     {"version: 1\nignore: [{id: zizmor/artipacked, path: ./docs/a.yml, reason: x}]\n", `ignore[0]: path must look like docs/a.yml, without ./ at the start, not "./docs/a.yml"`},
		"excluded path":      {"version: 1\nexclude_paths: [docs, ./examples]\n", `exclude_paths[1] must look like docs/a.yml, without ./ at the start, not "./examples"`},
		"excluded root":      {"version: 1\nexclude_paths: [./]\n", `exclude_paths[0] must look like docs/a.yml`},
		"Windows path":       {"version: 1\nexclude_paths: ['docs\\a.yml']\n", `exclude_paths[0] must look like docs/a.yml, without ./ at the start, not "docs\\a.yml"`},
		"excluded elsewhere": {"version: 1\nrepositories: [{name: a/b, exclude_paths: [/examples]}]\n", `repositories[0].exclude_paths[0] must look like docs/a.yml`},
		"bad date":           {"version: 1\nignore: [{id: CVE-2026-1, reason: x, until: soon}]\n", "not a date"},
		"wrong version":      {"version: 2\n", "version must be 1"},
		"no version":         {"fail_on: critical\n", `mendwire.yml: version is required: add "version: 1"`},
		"empty file":         {"", `mendwire.yml is empty: add at least "version: 1"`},
		"only a comment":     {"---\n# version: 1\n", `mendwire.yml is empty: add at least "version: 1"`},
		"second document":    {"version: 1\n---\nfail_on: low\n", "more than one YAML document, and only the first is read; remove the --- or ... in the middle"},
		"after an empty one": {"version: 1\n---\n# nothing here\n--- {fail_on: low}\n", "more than one YAML document"},
		"after the end":      {"version: 1\n...\nfail_on: low\n", "more than one YAML document"},
		"first one is empty": {"---\n---\nversion: 1\nfail_on: low\n", "more than one YAML document"},
		"watch repository":   {"version: 1\nwatch: [{repository: sdk, ecosystem: npm, packages: [ui]}]\n", "watch[0]: repository must look like owner/name"},
		"watch ecosystem":    {"version: 1\nwatch: [{repository: a/b, ecosystem: pypi, packages: [ui]}]\n", `watch[0]: ecosystem must be one of npm, PyPI, Go, crates.io, RubyGems, Packagist, not "pypi"`},
		"watch packages":     {"version: 1\nwatch: [{repository: a/b, ecosystem: npm}]\n", "watch[0]: packages is required"},
		"watch package name": {"version: 1\nwatch: [{repository: a/b, ecosystem: npm, packages: [ui, ' ']}]\n", "watch[0]: packages has an empty name"},
		"agent model":        {"version: 1\nagent: {enabled: true, model: acme/m}\n", `agent.model: "acme/m" has the unknown provider`},
		"agent attempts":     {"version: 1\nagent: {enabled: true, attempts: 0}\n", "agent.attempts must be"},
		"agent budget":       {"version: 1\nagent: {enabled: true, max_budget_usd: 0}\n", "agent.max_budget_usd must be"},
		"agent timeout":      {"version: 1\nagent: {enabled: true, timeout: 0s}\n", "agent.timeout must be"},
		"triage model":       {"version: 1\ntriage: {mode: 'off', model: acme/m}\n", `triage.model: "acme/m" has the unknown provider`},
		"empty test":         {"version: 1\nrepositories: [{name: a/b, test: [npm ci, ' ']}]\n", "repositories[0].test[1] runs nothing"},
		"forgotten test":     {"version: 1\nrepositories: [{name: a/b, test: [~]}]\n", "repositories[0].test[0] runs nothing"},
		"test is a comment":  {"version: 1\nrepositories: [{name: a/b, test: [\"# npm test\\n\\n  # later\"]}]\n", "repositories[0].test[0] runs nothing"},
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
		"what is off":         "version: 1\nagent: {enabled: false, attempts: 0, max_budget_usd: 0, timeout: 0s}\ntriage: {mode: 'off', max_budget_usd: 0, timeout: 0s}\n",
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

func TestParseReportsEveryProblemAtOnce(t *testing.T) {
	t.Parallel()
	_, err := Parse("mendwire.yml", []byte(`
version: 2
mode: merge
fail_on: urgent
sources: {osv: false, zero_wire: false, vendor: false}
watch: [{repository: sdk}]
ignore: [{path: docs/a.yml, repository: web}]
repositories: [{name: web, owner: "@sam"}, {name: web}]
limits: {pull_requests: 0, agent_runs: -1, parallel: 0, test_timeout: 0s}
providers: [{name: Acme, url: "ftp://acme.test", key: TOKEN, prices: [{input: -1}]}]
agent: {enabled: true, model: glm-5.4, attempts: 0, max_budget_usd: 0, timeout: 0s}
triage: {mode: always, model: "", max_budget_usd: 0, timeout: 0s}
tracker: {repository: security, new_issues: -1, deadlines: {high: -1}}
`))
	want := `mendwire.yml: version must be 1, not 2
mode must be "report" or "pull-request", not "merge"
fail_on must be low, medium, high or critical, not "urgent"
sources: at least one must be enabled
watch[0]: repository must look like owner/name, not "sdk"
watch[0]: ecosystem must be one of npm, PyPI, Go, crates.io, RubyGems, Packagist, not ""
watch[0]: packages is required
ignore[0]: id is required
ignore[0]: reason is required, so the decision can be reviewed later
ignore[0]: path only works for the rule of a scanner, such as zizmor/artipacked
ignore[0]: repository must look like owner/name, not "web"
repositories[0]: name must look like owner/name, not "web"
repositories[0]: owner must be a GitHub user name without @, not "@sam"
repositories[1]: name must look like owner/name, not "web"
repositories[1]: web is listed twice
limits.pull_requests must be at least 1
limits.agent_runs cannot be negative
limits.parallel must be at least 1
limits.test_timeout must be positive
providers[0]: name may only have small letters, digits and hyphens, not "Acme"
providers[0]: url must start with https://, or with http:// for this computer, and have no password or query
providers[0]: key is the name of an environment variable that ends in _KEY, not the key itself
providers[0].prices[0]: model is required
providers[0].prices[0]: a price cannot be negative
agent.model: "glm-5.4" does not say who runs it; write provider/model, for example llmgateway/glm-5.4
agent.attempts must be at least 1
agent.max_budget_usd must be positive
agent.timeout must be positive
triage.mode must be "off", "watch", "suggest" or "lead", not "always"
triage.model: is required
triage.max_budget_usd must be positive
triage.timeout must be positive
tracker.repository must look like owner/name, not "security"
tracker.new_issues cannot be negative
tracker.deadlines cannot be negative`
	if got := fmt.Sprint(err); got != want {
		t.Errorf("problems:\n%s\n\nwant:\n%s", got, want)
	}
}

// The defaults on the page are the real ones, and its examples are valid.
func TestDocumentedDefaults(t *testing.T) {
	t.Parallel()
	page, err := os.ReadFile("../../docs/configuration.md")
	if err != nil {
		t.Fatal(err)
	}
	_, block, _ := strings.Cut(string(page), "```yaml\n")
	block, _, _ = strings.Cut(block, "```")
	got, err := Parse("docs/configuration.md", []byte(block))
	if err != nil {
		t.Fatal(err)
	}
	got.Watch, got.PrivatePackages, got.ExcludePaths, got.ProductionGroups, got.Ignore, got.Repositories, got.Providers = nil, nil, nil, nil, nil, nil, nil
	if want := Default(); !reflect.DeepEqual(got, want) {
		t.Errorf("documented:\n%+v\ndefaults:\n%+v", got, want)
	}
}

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

func TestIgnoreMatches(t *testing.T) {
	t.Parallel()
	finding := model.Finding{
		Component: model.Component{Ecosystem: model.EcosystemPyPI, Name: "typing-extensions"},
		Advisory:  model.Advisory{ID: "GHSA-1", Aliases: []string{"CVE-2026-1"}},
	}
	until := Date{time.Date(2027, 1, 31, 0, 0, 0, 0, time.UTC)}
	lastDay, dayAfter := until.Add(23*time.Hour), until.Add(24*time.Hour)
	tests := []struct {
		name   string
		ignore Ignore
		now    time.Time
		want   bool
	}{
		{"alias", Ignore{ID: "CVE-2026-1"}, lastDay, true},
		{"other advisory", Ignore{ID: "CVE-2026-2"}, lastDay, false},
		{"same package", Ignore{ID: "CVE-2026-1", Package: "typing-extensions"}, lastDay, true},
		{"same package, as people write it", Ignore{ID: "CVE-2026-1", Package: "Typing_Extensions"}, lastDay, true},
		{"other package", Ignore{ID: "CVE-2026-1", Package: "black"}, lastDay, false},
		{"last day", Ignore{ID: "CVE-2026-1", Until: until}, lastDay, true},
		{"expired", Ignore{ID: "CVE-2026-1", Until: until}, dayAfter, false},
	}
	for _, tt := range tests {
		if got := tt.ignore.Matches(finding, tt.now); got != tt.want {
			t.Errorf("%s: Matches = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestIgnoredIn(t *testing.T) {
	t.Parallel()
	cfg := Config{Ignore: []Ignore{{ID: "everywhere"}, {ID: "web", Repository: "acme/web"}, {ID: "web too", Repository: "Acme/Web"}, {ID: "api", Repository: "acme/api"}}}
	for repository, want := range map[string]string{
		"":         "everywhere",
		"acme/web": "everywhere, web, web too",
		"acme/api": "everywhere, api",
	} {
		var ids []string
		for _, entry := range cfg.IgnoredIn(repository) {
			ids = append(ids, entry.ID)
		}
		if got := strings.Join(ids, ", "); got != want {
			t.Errorf("IgnoredIn(%q) = %s, want %s", repository, got, want)
		}
	}
}

func TestDeadlinesAndOwners(t *testing.T) {
	t.Parallel()
	cfg, err := Parse("m.yml", []byte("version: 1\nrepositories: [{name: a/b, owner: sam}, {name: a/c}]\ntracker: {deadlines: {critical: 5, high: 0}}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Owner("a/b") != "sam" || cfg.Owner("A/B") != "sam" || cfg.Owner("a/c") != "" || cfg.Owner("a/d") != "" {
		t.Error("wrong owners")
	}
	for _, tt := range []struct {
		priority  model.Severity
		exploited bool
		want      int
	}{{model.SeverityCritical, true, 3}, {model.SeverityHigh, true, 3}, {model.SeverityCritical, false, 5}, {model.SeverityHigh, false, 0}, {model.SeverityMedium, false, 0}} {
		if got := cfg.Tracker.Deadlines.Days(tt.priority, tt.exploited); got != tt.want {
			t.Errorf("%s, exploited %v: %d days, want %d", tt.priority, tt.exploited, got, tt.want)
		}
	}
	if _, err := Parse("m.yml", []byte("version: 1\nrepositories: [{name: a/b, owner: '@sam'}]\ntracker: {deadlines: {high: -1}}\n")); err == nil ||
		!strings.Contains(err.Error(), "without @") || !strings.Contains(err.Error(), "deadlines cannot be negative") {
		t.Errorf("err = %v", err)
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
