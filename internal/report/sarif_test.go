package report

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/yezz123/mendwire/internal/model"
)

func TestSARIF(t *testing.T) {
	t.Parallel()
	report := sample()
	report.Findings[3].Advisory.Summary = ""
	report.Findings = append(report.Findings, model.Finding{Component: report.Findings[0].Component, Advisory: model.Advisory{ID: "CVE-2026-4"}}) // nobody rated it
	var log sarifLog
	if err := json.Unmarshal([]byte(render(t, "sarif", report)), &log); err != nil {
		t.Fatal(err)
	}
	run := log.Runs[0]
	if len(run.Tool.Driver.Rules) != 4 || len(run.Results) != 5 {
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
	if got := strings.Join(scores, " "); got != "9.5 8.0 2.0 5.5" { // GitHub shows critical from 9, high from 7, medium from 4
		t.Errorf("severities = %s", got)
	}
	if got := run.Results[4].Level; got != "warning" {
		t.Errorf("the level without a rating is %q", got)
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
