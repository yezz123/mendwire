package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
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

func TestCount(t *testing.T) {
	t.Parallel()
	for noun, want := range map[string]string{"file": "2 files", "vulnerability": "2 vulnerabilities", "day": "2 days", "key": "2 keys"} {
		if got := Count(2, noun); got != want {
			t.Errorf("%s: %q, want %q", noun, got, want)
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

// Trivy can name the fix of an older release line. That is worth knowing, but
// nobody should go back to it.
func TestNoReportAdvisesAnOlderVersion(t *testing.T) {
	t.Parallel()
	report := sample()
	report.Findings = report.Findings[1:2]
	report.Findings[0].FixedVersion = "15.4.8"
	requireContains(t, render(t, "table", report), "fixed in 15.4.8")
	requireContains(t, render(t, "markdown", report), "| no fix yet |")
	if text := render(t, "sarif", report); strings.Contains(text, "Update to") {
		t.Errorf("code scanning advises it:\n%s", text)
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

// own is a result about a project's own files. Its texts come from outside.
func own() *OwnFiles {
	return &OwnFiles{
		Checked: []string{"secrets", "unsafe workflows"}, Known: 2, Failing: 1, Accepted: make([]model.AcceptedWeakness, 1),
		Found: []model.Weakness{
			{Tool: "gitleaks", Rule: "key", Title: "looks like a \x1bsecret @team <img src=x>", File: "app/a b|c.py", Line: 3, Severity: model.SeverityCritical, URL: "javascript:x"},
			{Tool: "zizmor", Rule: "artipacked", Title: "credentials", File: ".github/workflows/ci.yml", Line: 9, Severity: model.SeverityMedium, URL: "https://docs.test/#artipacked"},
			{Tool: "zizmor", Rule: "artipacked", Title: "credentials", File: ".github/workflows/ci.yml", Severity: model.SeverityMedium, URL: "javascript:x"},
		},
	}
}

func TestOwnFilesFitEveryFormat(t *testing.T) {
	t.Parallel()
	report := sample()
	report.OwnFiles, report.Folder = own(), "web"
	report.Failing++
	requireContains(t, render(t, "table", report),
		"In the project's own files\n  critical  gitleaks/key       app/a b|c.py:3              looks like a secret @team <img src=x>\n",
		"  medium    zizmor/artipacked  .github/workflows/ci.yml    credentials\n",
		"Found 3 new problems in the project's own files: 1 critical, 2 medium.\n1 of them counts against this check (high or worse, or unrated).\n",
		"2 problems in the project's own files in the baseline too, and not listed here.\n1 problem in the project's own files accepted in the configuration.\n",
	)
	markdown := render(t, "markdown", report)
	requireContains(t, markdown, "\n### In the project's own files\n\n| Severity |", "| `.github/workflows/ci.yml:9`, `.github/workflows/ci.yml` |", "Found 3 new problems")
	if strings.Contains(markdown, "<img") || strings.Contains(markdown, " @team") || strings.Contains(markdown, "b|c") || strings.Contains(markdown, "javascript:x") {
		t.Errorf("a text from outside became Markdown:\n%s", markdown)
	}
	before := render(t, "table", sample())
	line, _, _ := strings.Cut(before[strings.Index(before, "of them count")-2:], "\n")
	requireContains(t, render(t, "table", report), line) // the vulnerabilities count as before

	var log sarifLog
	if err := json.Unmarshal([]byte(render(t, "sarif", report)), &log); err != nil {
		t.Fatal(err)
	}
	rules, results := log.Runs[0].Tool.Driver.Rules, log.Runs[0].Results
	secret, first, second := results[len(results)-3], results[len(results)-2], results[len(results)-1]
	if secret.RuleID != "gitleaks/key" || secret.Level != "error" || secret.Message.Text != "looks like a secret @team <img src=x>" || secret.Locations[0].Physical.Artifact.URI != "web/app/a%20b%7Cc.py" || secret.Locations[0].Physical.Region.StartLine != 3 {
		t.Errorf("the secret is %+v", secret)
	}
	if first.Level != "warning" || second.Locations[0].Physical.Region.StartLine != 1 {
		t.Errorf("the workflow has %+v and %+v", first, second)
	}
	for _, own := range []sarifResult{secret, first, second} {
		if own.Fingerprints != nil { // GitHub only makes one from the line when there is none
			t.Errorf("%s has the fingerprint %v", own.RuleID, own.Fingerprints)
		}
	}
	if rule := rules[len(rules)-1]; rule.ID != "zizmor/artipacked" || rule.HelpURI != "https://docs.test/#artipacked" || rule.Properties.SecuritySeverity != "5.5" || rules[len(rules)-2].ID != "gitleaks/key" || rules[len(rules)-2].HelpURI != "" || strings.Contains(rules[len(rules)-2].Help.Markdown, "<img") {
		t.Errorf("rules = %+v", rules[len(rules)-2:])
	}
	requireContains(t, render(t, "json", Report{OwnFiles: &OwnFiles{}}), `"checked": []`, `"found": []`)
	if text := render(t, "json", Report{}); strings.Contains(text, "own_files") {
		t.Errorf("nobody asked for the project's own files:\n%s", text)
	}
}

func TestOwnFilesAreNeverCleanWithoutACheck(t *testing.T) {
	t.Parallel()
	every := []string{"secrets", "unsafe workflows", "unsafe server settings"}
	for want, report := range map[string]Report{
		"No supported dependency files or packages were found. No secrets, unsafe workflows or unsafe server settings in the project's own files.": {OwnFiles: &OwnFiles{Checked: every}},
		"No supported dependency files or packages were found. No new secrets in the project's own files.":                                         {OwnFiles: &OwnFiles{Checked: every[:1], Known: 1}},
		"The check is incomplete. No secrets or unsafe workflows in the project's own files.":                                                      {OwnFiles: &OwnFiles{Checked: every[:2]}, Problems: []string{"trivy: down"}},
		"The check is incomplete. Nothing could be checked.":                                                                                       {OwnFiles: &OwnFiles{}, Problems: []string{"docker: down"}},
		"The check is incomplete. Found 1 problem in the project's own files: 1 unknown. 1 of them counts against this check (high or worse, or unrated).": {
			OwnFiles: &OwnFiles{Found: make([]model.Weakness, 1), Failing: 1}, Failing: 1, Threshold: model.SeverityHigh, Problems: []string{"trivy: down"},
		},
	} {
		if got := Verdict(report); got != want {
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
