package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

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
		Components: 9, Files: []string{"a", "b"},
		Findings: []model.Finding{
			{Component: node, Advisory: urgent, FixedVersion: "26.15.1"},
			{Component: next, Advisory: advisory, FixedVersion: "16.0.9"},
			{Component: elsewhere, Advisory: advisory, FixedVersion: "16.0.9"},
			{Component: next, Advisory: other, FixedVersion: "16.1.0"},
		},
		Notices: []model.Notice{{Title: hostile, Detail: "Look", URL: "https://zw.test/notice"}},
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
	report := sample()
	report.Findings[0].Advisory.Briefing += "\x1b[2J"
	report.Findings[3].Advisory.Summary = strings.Repeat("a", maxSummary+1)
	text := render(t, "table", report)
	requireContains(t, text,
		"  "+strings.Repeat("a", maxSummary-1)+"…\n",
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
	report := Report{Components: 3, Files: []string{"uv.lock", "examples/uv.lock"}, Findings: []model.Finding{
		{Component: component("starlette", "uv.lock", model.ScopeRuntime), Advisory: advisory},
		{Component: component("mkdocs", "uv.lock", model.ScopeDevelopment), Advisory: advisory},
		{Component: component("jinja2", "uv.lock", model.ScopeDevelopment), Advisory: advisory},
		{Component: component("jinja2", "examples/uv.lock", model.ScopeRuntime), Advisory: advisory},
		{Component: component("jinja2", "docs/uv.lock", model.ScopeDevelopment), Advisory: advisory},
		{Component: component("idna", "requirements.txt", ""), Advisory: advisory},
	}}
	table := render(t, "table", report)
	requireContains(t, table,
		"mkdocs@1.0  uv.lock  (development only)\n",
		"jinja2@1.0  uv.lock, examples/uv.lock, docs/uv.lock\n",
		"2 in what the project runs, 3 only in tools for development, tests or docs, 1 in files that do not say.",
	)
	if strings.Count(table, "development only") != 1 {
		t.Errorf("only mkdocs is development only:\n%s", table)
	}
	requireContains(t, render(t, "markdown", report), "| uv.lock (development only) |")
	if text := render(t, "table", sample()); strings.Contains(text, "in what the project runs") {
		t.Errorf("files that say nothing about use produce no count:\n%s", text)
	}
}

func TestAttackData(t *testing.T) {
	t.Parallel()
	report := sample()
	report.Findings[1].Advisory.Exploited = &model.Exploited{Added: "2026-09-02"}
	report.Findings[1].Advisory.EPSS = &model.EPSS{Score: 0.74037}
	report.Findings[2].Advisory.Exploited = &model.Exploited{Added: "2026-09-02"}
	report.Findings[2].Advisory.EPSS = &model.EPSS{Score: 0.74037}
	report.Findings[3].Advisory.EPSS = &model.EPSS{Score: 0.0004}
	report.Gaps = []string{"epss: GET https://epss.test: 503"}

	table := render(t, "table", report)
	requireContains(t, table,
		"(exploited, EPSS 74%) ",
		"(EPSS <0.1%) Second",
		"Attackers already use these, according to CISA:\n  CVE-2026-1  listed 2026-09-02\n",
		"not added: epss: GET https://epss.test: 503",
		"Some findings may lack what is known about attacks on them",
	)
	if strings.Count(table, "listed 2026-09-02") != 1 {
		t.Error("an advisory in two places is listed twice")
	}
	requireContains(t, render(t, "markdown", report),
		"| [CVE-2026-1](https://osv.dev/1) (exploited, EPSS 74%), CVE-2026-2 (EPSS &lt;0.1%) |",
		"### Used by attackers, according to CISA\n\n- [CVE-2026-1](https://osv.dev/1) in `next@16.0.1`: ",
		"(listed 2026-09-02, EPSS 74%)",
		"### Not added\n\n- epss: GET https://epss.test: 503",
	)
	var log sarifLog
	if err := json.Unmarshal([]byte(render(t, "sarif", report)), &log); err != nil {
		t.Fatal(err)
	}
	for _, rule := range log.Runs[0].Tool.Driver.Rules {
		if exploited := slices.Contains(rule.Properties.Tags, "known-exploited"); exploited != (rule.ID == "CVE-2026-1") {
			t.Errorf("rule %s has tags %v", rule.ID, rule.Properties.Tags)
		}
	}
	for i, want := range []string{
		"node@26.14.0 is affected by CVE-2026-3. Update to 26.15.1 or later.",
		"next@16.0.1 is affected by CVE-2026-1. Update to 16.0.9 or later. Known about attacks: exploited, EPSS 74%.",
		"next@16.0.1 is affected by CVE-2026-1. Update to 16.0.9 or later. Known about attacks: exploited, EPSS 74%.",
		"next@16.0.1 is affected by CVE-2026-2. Update to 16.1.0 or later. Known about attacks: EPSS <0.1%.",
	} {
		if got := log.Runs[0].Results[i].Message.Text; got != want {
			t.Errorf("result %d says %q, want %q", i, got, want)
		}
	}
	if text := render(t, "table", sample()); strings.Contains(text, "EPSS") || strings.Contains(text, "exploited") {
		t.Errorf("attack data appeared without any:\n%s", text)
	}
}

func TestEveryBriefingIsListedOnce(t *testing.T) {
	t.Parallel()
	report := sample()
	for i := range report.Findings {
		report.Findings[i].Advisory = report.Findings[0].Advisory
	}
	// Other aliases can lead to another briefing for the same advisory.
	report.Findings[2].Advisory.Briefing = "https://zw.test/4"
	report.Findings[3].Advisory.ID = "CVE-2026-5"
	for format, want := range map[string][]string{
		"table": {"  CVE-2026-3 https://zw.test/3\n", "  CVE-2026-3 https://zw.test/4\n", "  CVE-2026-5 https://zw.test/3\n"},
		"markdown": {
			"- [CVE-2026-3](https://zw.test/3): Third\n", "- [CVE-2026-3](https://zw.test/4): Third\n", "- [CVE-2026-5](https://zw.test/3): Third\n",
		},
	} {
		text := render(t, format, report)
		for _, line := range want {
			if strings.Count(text, line) != 1 {
				t.Errorf("%s does not have %q once:\n%s", format, line, text)
			}
		}
	}
}

func TestCountWithoutUnfixed(t *testing.T) {
	t.Parallel()
	report := sample()
	report.Findings[1].FixedVersion = ""
	report.Failing, report.IgnoreUnfixed = 2, true
	const counted = "2 of them count against this check (high or worse, unrated, or urgent; only with a fix)."
	for _, text := range []string{render(t, "table", report), render(t, "markdown", report), Verdict(report)} {
		requireContains(t, text, counted)
	}
	requireContains(t, render(t, "json", report), `"ignore_unfixed": true`)
}

func TestUnreadListOfExploitedVulnerabilities(t *testing.T) {
	t.Parallel()
	report := sample()
	report.Gaps = []string{"cisa-kev: GET https://kev.test: 503", "epss: GET https://epss.test: 503"}
	report.Undecided = report.Gaps[:1]
	const reason = "The check is incomplete because the list of vulnerabilities that attackers use could not be read."
	for _, format := range []string{"table", "markdown"} {
		requireContains(t, render(t, format, report), reason, "cisa-kev: GET https://kev.test: 503")
	}
	var log sarifLog
	if err := json.Unmarshal([]byte(render(t, "sarif", report)), &log); err != nil {
		t.Fatal(err)
	}
	if log.Runs[0].Invocations[0].ExecutionSuccessful {
		t.Error("sarif calls an incomplete check successful")
	}

	report.Undecided = nil
	if text := render(t, "table", report); strings.Contains(text, "incomplete") {
		t.Errorf("a missing score changes no verdict:\n%s", text)
	}
}

func TestPercent(t *testing.T) {
	t.Parallel()
	for share, want := range map[float64]string{0.74037: "74%", 0.1: "10%", 0.095: "10%", 0.0941: "9.4%", 0.0012: "0.1%", 0.0004: "<0.1%", 0: "<0.1%", 1: "100%"} {
		if got := percent(share); got != want {
			t.Errorf("percent(%v) = %q, want %q", share, got, want)
		}
	}
}

// Whatever a text from outside is used for, it must not act on the reader.
func TestOutsideTextIsHarmlessEverywhere(t *testing.T) {
	t.Parallel()
	const evil = "\x1b@octocat <img>"
	report := Report{
		Target: evil, Problems: []string{evil}, Gaps: []string{evil},
		Notices: []model.Notice{{Title: evil, Detail: evil, URL: evil, Path: evil}},
		Findings: []model.Finding{{
			Component: model.Component{Ecosystem: "npm", Name: evil, Version: evil, Path: evil},
			Advisory: model.Advisory{
				ID: evil, Summary: evil, URL: evil, Briefing: evil, Severity: model.SeverityHigh, Exploited: &model.Exploited{Added: evil},
			},
			FixedVersion: evil,
		}},
	}
	if table := render(t, "table", report); strings.Contains(table, "\x1b") {
		t.Errorf("the table can control the terminal: %q", table)
	}
	markdown := render(t, "markdown", report)
	for _, title := range []string{"Urgent according to Zero Wire", "Used by attackers, according to CISA", "Check by hand", "Problems", "Not added"} {
		requireContains(t, markdown, "\n### "+title+"\n\n- ")
	}
	markdown = regexp.MustCompile("`[^`\n]*`").ReplaceAllString(markdown, "") // code is shown as it is written
	for _, bad := range []string{"\x1b", "@octocat", "<img"} {
		if strings.Contains(markdown, bad) {
			t.Errorf("%q survived in:\n%s", bad, markdown)
		}
	}
	var log sarifLog
	if err := json.Unmarshal([]byte(render(t, "sarif", report)), &log); err != nil {
		t.Fatal(err)
	}
	run := log.Runs[0]
	texts := []sarifText{run.Tool.Driver.Rules[0].ShortDescription, run.Results[0].Message}
	for _, notification := range run.Invocations[0].Notifications {
		texts = append(texts, notification.Message)
	}
	if len(texts) != 4 || strings.Contains(fmt.Sprint(texts), "\x1b") {
		t.Errorf("SARIF has the texts %q", texts)
	}
}

func TestMarkdownDefusesOutsideText(t *testing.T) {
	t.Parallel()
	report := sample()
	report.Findings[3].Advisory.URL = "https://osv.dev/2|@octocat"
	text := render(t, "markdown", report)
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

func TestPrintable(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]string{
		"two\n\tlines":             "two\n\tlines",
		"50%\rdone\x1b[2J\u202e":   "50% done[2J",
		"::error::a":               ": :error::a",
		"a\n \t::error::b":         "a\n \t: :error::b",
		"std::vector, a::b::c":     "std::vector, a::b::c",
		"a ##[add-mask]b":          "a ## [add-mask]b",
		"##\u200b[error]b":         "## [error]b",
		":\x00:error::a":           ": :error::a",
		"# Title [1], ## Part [2]": "# Title [1], ## Part [2]",
	} {
		if got := Printable(text); got != want {
			t.Errorf("Printable(%q) = %q, want %q", text, got, want)
		}
	}
}

func TestLinkNeedsAPlainAddress(t *testing.T) {
	t.Parallel()
	for _, address := range []string{
		"https://osv.dev/CVE-2026-1", "https://a.test:8080/~b/?c=d&e=%20,'*!$;+@#f_g",
		FileURL("acme/web", "c0ffee", "docs/[id] (1)|ü.md", 3),
	} {
		if got, want := Link("text", address), "[text]("+address+")"; got != want {
			t.Errorf("Link to %q = %q, want %q", address, got, want)
		}
	}
	for _, address := range []string{
		"", "http://a.test", "javascript:alert(1)", "javascript:a//https://a.test", "https://a.test/|@octocat", `https://a.test/\`, "https://a.test/)",
		"https://a.test/ b", "https://a.test/\nb", "https://a.test/\x1b[2J", "https://a.test/\u202eb", "https://a.test/<b>",
	} {
		if got := Link("text", address); got != "text" {
			t.Errorf("Link to %q = %q, want only the text", address, got)
		}
	}
}

func TestMarkdownRowShowsTheHighestSeverity(t *testing.T) {
	t.Parallel()
	report := sample()
	report.Findings[0].Advisory.Severity = model.SeverityMedium // still first, because Zero Wire calls it urgent
	worse := report.Findings[0]
	worse.Advisory = model.Advisory{ID: "CVE-2026-4", Severity: model.SeverityCritical}
	report.Findings = append(report.Findings, worse)
	requireContains(t, render(t, "markdown", report), "| critical | `node@26.14.0` | `26.15.1` | CVE-2026-3, CVE-2026-4 |")
}

func TestMarkdownStaysShort(t *testing.T) {
	t.Parallel()
	finding := sample().Findings[0]
	var report Report
	for i := range maxMarkdownRows + 2 {
		finding.Component.Name = fmt.Sprintf("package-%d", i)
		report.Findings = append(report.Findings, finding)
	}
	for i := range 6 {
		finding.Advisory.ID, finding.Component.Path = fmt.Sprintf("CVE-2026-%d", 10+i), fmt.Sprintf("a/long/path/to/project-%d/Dockerfile", i)
		finding.Component.Name = "package-0"
		report.Findings = append(report.Findings, finding)
	}
	text := render(t, "markdown", report)
	requireContains(t, text, "CVE-2026-13, and 2 more | Dockerfile:3, a/long/path/to/project-0/Dockerfile:3, ", "… |\n", "\n2 more components are left out here.\n")
	if rows := strings.Count(text, "\n| critical |"); rows != maxMarkdownRows {
		t.Errorf("got %d rows, want %d", rows, maxMarkdownRows)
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
	requireContains(t, render(t, "json", Report{}), `"files": []`, `"findings": []`)
}

func TestSARIF(t *testing.T) {
	t.Parallel()
	report := sample()
	report.Findings[3].Advisory.Summary = ""
	var log sarifLog
	if err := json.Unmarshal([]byte(render(t, "sarif", report)), &log); err != nil {
		t.Fatal(err)
	}
	run := log.Runs[0]
	if len(run.Tool.Driver.Rules) != 3 || len(run.Results) != 4 {
		t.Fatalf("got %d rules and %d results", len(run.Tool.Driver.Rules), len(run.Results))
	}
	if rules := run.Tool.Driver.Rules; rules[1].HelpURI != "https://osv.dev/1" || rules[2].HelpURI != "" {
		t.Errorf("only an HTTPS address may be a link: %q, %q", rules[1].HelpURI, rules[2].HelpURI)
	}
	if got := run.Tool.Driver.Rules[2].ShortDescription.Text; got != "CVE-2026-2" {
		t.Errorf("without a summary, the description is %q, want the ID", got)
	}
	first := run.Results[0]
	if first.Level != "error" || first.Locations[0].Physical.Region.StartLine != 3 || first.Message.Text != "node@26.14.0 is affected by CVE-2026-3. Update to 26.15.1 or later." {
		t.Errorf("first result = %+v", first)
	}
	if run.Results[1].Locations[0].Physical.Region.StartLine != 1 {
		t.Error("a result without a line must point at line 1")
	}
	var scores []string
	for _, rule := range run.Tool.Driver.Rules {
		scores = append(scores, rule.Properties.SecuritySeverity)
	}
	if got := strings.Join(scores, " "); got != "9.5 8.0 2.0" { // GitHub shows critical from 9, high from 7
		t.Errorf("severities = %s", got)
	}
}

// GitHub refuses a rule without these texts, or with a description over its limit.
func TestSARIFRulesExplainThemselves(t *testing.T) {
	t.Parallel()
	report := sample()
	report.Findings[0].Advisory.Exploited = &model.Exploited{}
	report.Findings[3].Advisory.Summary = strings.Repeat("ü", maxDescription+1)
	var log sarifLog
	if err := json.Unmarshal([]byte(render(t, "sarif", report)), &log); err != nil {
		t.Fatal(err)
	}
	rules := log.Runs[0].Tool.Driver.Rules
	for _, rule := range rules {
		for _, description := range []string{rule.ShortDescription.Text, rule.FullDescription.Text} {
			if length := utf8.RuneCountInString(description); length == 0 || length > maxDescription {
				t.Errorf("%s has a description with %d characters", rule.ID, length)
			}
		}
		if rule.Help.Text == "" || strings.ContainsAny(rule.Help.Text+rule.Help.Markdown, "\x1b\u202e") {
			t.Errorf("%s has the help %q", rule.ID, rule.Help)
		}
	}
	if got, want := rules[0].Help.Markdown, "Third\n\nKnown about attacks: exploited.\n\n[Zero Wire briefing](https://zw.test/3)"; got != want {
		t.Errorf("help = %q, want %q", got, want)
	}
	if got := rules[1].Help.Markdown; strings.Contains(got, "<img") || strings.Contains(got, "[click]") || !strings.HasSuffix(got, "[CVE-2026-1](https://osv.dev/1)") {
		t.Errorf("a summary from outside became Markdown: %q", got)
	}
}

func TestSARIFPathsStartAtTheRootOfTheRepository(t *testing.T) {
	t.Parallel()
	for _, test := range []struct{ folder, path, want string }{
		{"", "web/package-lock.json", "web/package-lock.json"},
		{"services/web", "package-lock.json", "services/web/package-lock.json"},
		{"my app", "ü/50% #1?.txt", "my%20app/%C3%BC/50%25%20%231%3F.txt"},
		{"", "registry.test:5000/app", "./registry.test:5000/app"}, // without ./, the colon would end a scheme
	} {
		report := sample()
		report.Folder, report.Findings = test.folder, report.Findings[:1]
		report.Findings[0].Component.Path = test.path
		var log sarifLog
		if err := json.Unmarshal([]byte(render(t, "sarif", report)), &log); err != nil {
			t.Fatal(err)
		}
		if got := log.Runs[0].Results[0].Locations[0].Physical.Artifact.URI; got != test.want {
			t.Errorf("%q in %q has the address %q, want %q", test.path, test.folder, got, test.want)
		}
	}
}

func TestSARIFFingerprintsFollowTheProblem(t *testing.T) {
	t.Parallel()
	fingerprints := func(report Report) []string {
		var log sarifLog
		if err := json.Unmarshal([]byte(render(t, "sarif", report)), &log); err != nil {
			t.Fatal(err)
		}
		var all []string
		for _, result := range log.Runs[0].Results {
			all = append(all, result.Fingerprints["primaryLocationLineHash"])
		}
		return all
	}
	one := func() Report {
		report := sample()
		report.Findings = report.Findings[:1]
		return report
	}
	first := fingerprints(one())[0]
	if !regexp.MustCompile(`^[0-9a-f]{16}:1$`).MatchString(first) {
		t.Errorf("fingerprint = %q", first)
	}
	for _, test := range []struct {
		change string
		edit   func(*Report)
		same   bool
	}{
		{"line", func(r *Report) { r.Findings[0].Component.Line = 9 }, true},
		{"version", func(r *Report) { r.Findings[0].Component.Version = "26.14.1" }, false},
		{"severity", func(r *Report) { r.Findings[0].Advisory.Severity = model.SeverityLow }, true},
		{"advisory", func(r *Report) { r.Findings[0].Advisory.ID = "CVE-2026-9" }, false},
		{"name", func(r *Report) { r.Findings[0].Component.Name = "bun" }, false},
		{"ecosystem", func(r *Report) { r.Findings[0].Component.Ecosystem = "npm" }, false},
		{"file", func(r *Report) { r.Findings[0].Component.Path = "web/Dockerfile" }, false},
		{"folder", func(r *Report) { r.Folder = "web" }, false},
	} {
		report := one()
		test.edit(&report)
		if got := fingerprints(report)[0]; (got == first) != test.same {
			t.Errorf("with another %s: %q after %q, want the same: %t", test.change, got, first, test.same)
		}
	}
	report := one()
	older := report.Findings[0]
	older.Component.Version = "26.13.0"
	report.Findings = append(report.Findings, older)
	both := fingerprints(report)
	if both[0] != first || both[1] == first {
		t.Errorf("two versions in one file are two alerts: %q", both)
	}
	report.Findings = report.Findings[1:]
	if left := fingerprints(report); left[0] != both[1] {
		t.Errorf("without the first version, the second one is %q after %q", left, both)
	}
}

func TestSARIFSaysWhatIsMissing(t *testing.T) {
	t.Parallel()
	report := sample()
	report.Problems = []string{"web/yarn.lock: \x1b[2Jline 3"}
	report.Gaps = []string{"cisa-kev: 503", "epss: 503"}
	report.Undecided = report.Gaps[:1]
	var log struct {
		Runs []struct {
			Invocations []struct {
				ToolExecutionNotifications []struct {
					Level   string
					Message struct{ Text string }
				}
			}
		}
	}
	if err := json.Unmarshal([]byte(render(t, "sarif", report)), &log); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, notification := range log.Runs[0].Invocations[0].ToolExecutionNotifications {
		got = append(got, notification.Level+" "+notification.Message.Text)
	}
	if want := []string{"error web/yarn.lock: [2Jline 3", "error Not added: cisa-kev: 503", "note Not added: epss: 503"}; !slices.Equal(got, want) {
		t.Errorf("notifications = %q, want %q", got, want)
	}
	if text := render(t, "sarif", sample()); strings.Contains(text, "otifications") {
		t.Errorf("nothing is missing:\n%s", text)
	}
}

func TestFootnotesFitEveryFormat(t *testing.T) {
	t.Parallel()
	report := sample()
	report.Problems, report.Gaps = []string{"osv: down"}, []string{"epss: down"}
	report.Known, report.Private, report.Ignored = 2, 3, make([]scan.Ignored, 1)
	for _, format := range []string{"table", "markdown"} {
		text := render(t, format, report)
		requireContains(t, text,
			"2 vulnerabilities in the baseline too, and not listed here.",
			"1 finding accepted in the configuration.",
			"3 packages skipped as private.",
			"The check is incomplete because of the problems in this report.",
			`Some findings may lack what is known about attacks on them. See "not added" in this report.`,
		)
		if strings.Contains(text, "above") {
			t.Errorf("in Markdown, the lists are below:\n%s", text)
		}
	}
}

func TestSummaryNeverCallsAnIncompleteScanClean(t *testing.T) {
	t.Parallel()
	incomplete := Report{Components: 3, Files: []string{"a"}, Problems: []string{"osv: down"}}
	for _, format := range []string{"table", "markdown"} {
		text := render(t, format, incomplete)
		if strings.Contains(text, "No known vulnerabilities") || !strings.Contains(text, "incomplete") {
			t.Errorf("%s calls it clean:\n%s", format, text)
		}
	}
	clean := render(t, "table", Report{Components: 1, Files: []string{"a"}, Gaps: []string{"epss: down"}})
	if want := "not added: epss: down\n\nNo known vulnerabilities in 1 component in 1 file.\n"; clean != want {
		t.Errorf("without findings, there is nothing to explain:\n%s", clean)
	}
}

func TestVerdictSaysWhatWasChecked(t *testing.T) {
	t.Parallel()
	files, finding := []string{"a", "b"}, model.Finding{Advisory: model.Advisory{ID: "CVE-1", Severity: model.SeverityHigh}}
	for want, report := range map[string]Report{
		"No known vulnerabilities in 3 components in 2 files.":                                              {Components: 3, Files: files},
		"No new vulnerabilities in 3 components in 2 files.":                                                {Components: 3, Files: files, Known: 1},
		"Found 1 vulnerability in 3 components in 2 files: 1 high.":                                         {Components: 3, Files: files, Findings: []model.Finding{finding}},
		"Found 1 new vulnerability in 3 components in 2 files: 1 high.":                                     {Components: 3, Files: files, Known: 1, Findings: []model.Finding{finding}},
		"The check is incomplete. Nothing was found in 3 components in 2 files.":                            {Components: 3, Files: files, Problems: []string{"osv: down"}},
		"The check is incomplete. Nothing could be checked.":                                                {Files: files, Problems: []string{"a: broken"}},
		"Nothing was checked in 2 files.":                                                                   {Files: files},
		"Nothing to check: no supported dependency files or packages were found.":                           {},
		"Found 1 vulnerability: 1 high.":                                                                    {Reports: 1, Findings: []model.Finding{finding}},
		"No new vulnerabilities.":                                                                           {Reports: 1, Known: 1},
		"No known vulnerabilities in the report of the other tool. Mendwire itself found nothing to check.": {Reports: 1, Files: files},
	} {
		if got, _, _ := strings.Cut(Verdict(report), " 0 of them"); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}

func TestUnknownFormat(t *testing.T) {
	t.Parallel()
	if _, err := For("xml"); err == nil {
		t.Error("unknown format accepted")
	}
}
