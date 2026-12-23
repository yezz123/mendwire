package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/scan"
)

const hostile = "\x1b[2Jrun `rm` | <img src=x onerror=alert(1)> @octocat #1 [click](javascript:alert(1))\u202e\nnext"

func sample() Report {
	next := model.Component{Kind: model.KindPackage, Ecosystem: "npm", Name: "next", Version: "16.0.1", Path: "web/package-lock.json"}
	elsewhere := next
	elsewhere.Path = "docs/package-lock.json"
	node := model.Component{Kind: model.KindRuntime, Ecosystem: "runtime", Name: "node", Version: "26.14.0", Path: "Dockerfile", Line: 3}
	advisory := model.Advisory{ID: "CVE-2026-1", Summary: hostile, URL: "https://osv.dev/1", Severity: model.SeverityHigh}
	other := model.Advisory{ID: "CVE-2026-2", Summary: "Second", URL: "javascript:alert(1)", Severity: model.SeverityLow}
	urgent := model.Advisory{ID: "CVE-2026-3", Summary: "Third", Severity: model.SeverityCritical, Briefing: "https://zw.test/3"}
	return Report{
		Target: "demo", Threshold: model.SeverityHigh, Failing: 3, Tool: "1.0.0",
		Result: scan.Result{
			Components: 9, Files: []string{"a", "b"},
			Findings: []model.Finding{
				{Component: node, Advisory: urgent, FixedVersion: "26.15.1"},
				{Component: next, Advisory: advisory, FixedVersion: "16.0.9"},
				{Component: elsewhere, Advisory: advisory, FixedVersion: "16.0.9"},
				{Component: next, Advisory: other, FixedVersion: "16.1.0"},
			},
			Notices: []model.Notice{{Title: hostile, Detail: "Look", URL: "https://zw.test/notice"}},
		},
	}
}

func render(t *testing.T, format string, report Report) string {
	t.Helper()
	write, err := For(format)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := write(&out, report); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

func requireContains(t *testing.T, text string, wanted ...string) {
	t.Helper()
	for _, want := range wanted {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
}

func TestTable(t *testing.T) {
	t.Parallel()
	text := render(t, "table", sample())
	requireContains(t, text,
		"next@16.0.1  web/package-lock.json, docs/package-lock.json\n",
		"node@26.14.0  Dockerfile:3\n! critical  CVE-2026-3  fixed in 26.15.1  Third",
		"Found 4 vulnerabilities in 9 components in 2 files: 1 critical, 2 high, 1 low.",
		"3 of them count against this check",
	)
	if strings.ContainsAny(text, "\x1b\u202e") {
		t.Error("control characters reached the terminal")
	}
	if strings.Count(text, "CVE-2026-1 ") != 1 {
		t.Error("the same advisory is listed twice for one component")
	}
}

func TestScopes(t *testing.T) {
	t.Parallel()
	component := func(name, path string, scope model.Scope) model.Component {
		return model.Component{Kind: model.KindPackage, Ecosystem: "PyPI", Name: name, Version: "1.0", Path: path, Scope: scope}
	}
	advisory := model.Advisory{ID: "CVE-2026-9", Severity: model.SeverityHigh}
	report := Report{Result: scan.Result{Components: 3, Files: []string{"uv.lock", "examples/uv.lock"}, Findings: []model.Finding{
		{Component: component("starlette", "uv.lock", model.ScopeRuntime), Advisory: advisory},
		{Component: component("mkdocs", "uv.lock", model.ScopeDevelopment), Advisory: advisory},
		{Component: component("jinja2", "uv.lock", model.ScopeDevelopment), Advisory: advisory},
		{Component: component("jinja2", "examples/uv.lock", model.ScopeRuntime), Advisory: advisory},
		{Component: component("idna", "requirements.txt", ""), Advisory: advisory},
	}}}
	table := render(t, "table", report)
	requireContains(t, table,
		"mkdocs@1.0  uv.lock  (development only)\n",
		"jinja2@1.0  uv.lock, examples/uv.lock\n",
		"2 in what the project runs, 2 only in tools for development, tests or docs, 1 in files that do not say.",
	)
	if strings.Count(table, "development only") != 1 {
		t.Errorf("only mkdocs is development only:\n%s", table)
	}
	requireContains(t, render(t, "markdown", report), "| uv.lock (development only) |")
	if text := render(t, "table", sample()); strings.Contains(text, "in what the project runs") {
		t.Errorf("files that say nothing about use produce no count:\n%s", text)
	}
}

func TestMarkdownDefusesOutsideText(t *testing.T) {
	t.Parallel()
	text := render(t, "markdown", sample())
	requireContains(t, text,
		"| critical | `node@26.14.0` | `26.15.1` |",
		"| high | `next@16.0.1` | `16.1.0` | [CVE-2026-1](https://osv.dev/1), CVE-2026-2 |",
		"[CVE-2026-3](https://zw.test/3)",
	)
	for _, bad := range []string{"<img", "@octocat", "[click](", " #1", "\x1b"} {
		if strings.Contains(text, bad) {
			t.Errorf("%q survived in:\n%s", bad, text)
		}
	}
}

func TestJSONRoundTrips(t *testing.T) {
	t.Parallel()
	var decoded struct {
		Target   string `json:"target"`
		FailOn   string `json:"fail_on"`
		Findings []struct {
			FixedVersion string `json:"fixed_version"`
			Advisory     struct{ Severity string }
		}
	}
	if err := json.Unmarshal([]byte(render(t, "json", sample())), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Target != "demo" || decoded.FailOn != "high" || len(decoded.Findings) != 4 || decoded.Findings[0].Advisory.Severity != "critical" {
		t.Errorf("decoded = %+v", decoded)
	}
	if text := render(t, "json", Report{}); !strings.Contains(text, `"findings": []`) {
		t.Errorf("no findings must be an empty list: %s", text)
	}
}

func TestSARIF(t *testing.T) {
	t.Parallel()
	var log sarifLog
	if err := json.Unmarshal([]byte(render(t, "sarif", sample())), &log); err != nil {
		t.Fatal(err)
	}
	run := log.Runs[0]
	if len(run.Tool.Driver.Rules) != 3 || len(run.Results) != 4 {
		t.Fatalf("got %d rules and %d results", len(run.Tool.Driver.Rules), len(run.Results))
	}
	first := run.Results[0]
	if first.Level != "error" || first.Locations[0].Physical.Region.StartLine != 3 || first.Message.Text != "node@26.14.0 is affected by CVE-2026-3. Update to 26.15.1 or later." {
		t.Errorf("first result = %+v", first)
	}
	if run.Results[1].Locations[0].Physical.Region.StartLine != 1 {
		t.Error("a result without a line must point at line 1")
	}
}

func TestSummaryNeverCallsAnIncompleteScanClean(t *testing.T) {
	t.Parallel()
	incomplete := Report{Result: scan.Result{Components: 3, Files: []string{"a"}, Problems: []string{"osv: down"}}}
	for _, format := range []string{"table", "markdown"} {
		text := render(t, format, incomplete)
		if strings.Contains(text, "No known vulnerabilities") || !strings.Contains(text, "incomplete") {
			t.Errorf("%s calls it clean:\n%s", format, text)
		}
	}
	requireContains(t, render(t, "table", Report{Result: scan.Result{Components: 1, Files: []string{"a"}}}), "No known vulnerabilities in 1 component in 1 file.")
	requireContains(t, render(t, "table", Report{}), "Nothing to check")
}

func TestUnknownFormat(t *testing.T) {
	t.Parallel()
	if _, err := For("xml"); err == nil {
		t.Error("unknown format accepted")
	}
}
