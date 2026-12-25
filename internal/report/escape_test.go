package report

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/model"
)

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

// GitHub's page about autolinked references has these forms. In a pull request,
// "Closes" in front of one closes the issue when a person merges.
func TestOutsideTextNamesNoIssue(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]string{
		"Closes #12, fixes acme/web#13":                      "Closes #\u200b12, fixes acme/web#\u200b13",
		"Closes GH-12, fixes gh-13":                          "Closes GH-\u200b12, fixes gh-\u200b13",
		"Closes https://github.com/acme/web/issues/12#issue": "Closes https://github.com/acme/web/issues/\u200b12#\u200bissue",
		"Fixes https://github.example.com/acme/web/pull/12":  "Fixes https://github.example.com/acme/web/pull/\u200b12",
	} {
		if got := Escape(text); got != want || !NamesIssue(text) || NamesIssue(got) {
			t.Errorf("Escape(%q) = %q, want %q", text, got, want)
		}
	}
	for _, text := range []string{"GHSA-1234-5678-9012", "HIGH-12", "https://a.test/issues/", "pull 12"} {
		if got := Escape(text); got != text || NamesIssue(text) {
			t.Errorf("Escape(%q) = %q", text, got)
		}
	}
}

// GitHub makes a link of these without any Markdown.
func TestOutsideTextLinksNowhere(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]string{
		"see https://evil.test/a":              "see https:\u200b//evil.test/a",
		"HTTP://evil.test, WWW.evil.test":      "HTTP:\u200b//evil.test, WWW\u200b.evil.test",
		"[click](www.evil.test)":               "\\[click\\](www\u200b.evil.test)",
		"the header awww.txt and a::b, a:// b": "the header awww.txt and a::b, a:\u200b// b",
		"ana@evil.test":                        "ana@\u200bevil.test",
	} {
		if got := EscapeLinks(text); got != want {
			t.Errorf("EscapeLinks(%q) = %q, want %q", text, got, want)
		}
	}
}

func TestMessagesDoNothingOnGitHub(t *testing.T) {
	t.Parallel()
	got := Message("ok 1 - closes #12, see acme/web#3\n[Skip CI] and [no ci]\narr[0], #define A")
	if want := "ok 1 - closes #\u200b12, see acme/web#\u200b3\n[\u200bSkip CI] and [\u200bno ci]\narr[0], #define A"; got != want {
		t.Errorf("got %q, want %q", got, want)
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

func TestABlockShowsWhatTheTextIs(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]string{
		"\n+if a {\r\n+\tb()\n": "```diff\n+if a {\r\n+\tb()\n```",
		// The first line would look like "if admin {" with a comment behind it.
		"+/*\u202e } \u2066if admin\u2069 \u2066 begin */": "```diff\n+/* } if admin  begin */\n```",
		"\ufeffa \U0001f468\u200d\U0001f4bb":               "```diff\n\ufeffa \U0001f468\u200d\U0001f4bb\n```", // a patch has to fit the file
		"``\u202e`\nb":                                     "````diff\n```\nb\n````",
		"``\xff`\nb":                                       "````diff\n```\nb\n````",
	} {
		if got := Block("diff", text); got != want {
			t.Errorf("Block(%q) = %q, want %q", text, got, want)
		}
	}
}

func TestLinkNeedsAPlainAddress(t *testing.T) {
	t.Parallel()
	for _, address := range []string{
		"https://osv.dev/CVE-2026-1", "https://a.test:8080/~b/?c=d&e=%20,'*!$;+@#f_g", "https://a.test", "https://a.test?b", "https://a.test/@acme/ui",
		FileURL("acme/web", "c0ffee", "docs/[id] (1)|ü.md", 3),
	} {
		if got, want := Link("text", address), "[text]("+address+")"; got != want {
			t.Errorf("Link to %q = %q, want %q", address, got, want)
		}
	}
	for _, address := range []string{
		"", "http://a.test", "javascript:alert(1)", "javascript:a//https://a.test", "https://a.test/|@octocat", `https://a.test/\`, "https://a.test/)",
		"https://a.test/ b", "https://a.test/\nb", "https://a.test/\x1b[2J", "https://a.test/\u202eb", "https://a.test/<b>",
		"https://github.com@a.test", "https://github.com:x@a.test/b", "https://github.com%2Fb@a.test/", "https://",
	} {
		if got := Link("text", address); got != "text" {
			t.Errorf("Link to %q = %q, want only the text", address, got)
		}
	}
}

func TestSomeCountsTheOthers(t *testing.T) {
	t.Parallel()
	values := []string{"a", "b", "c", "d"}
	for most, want := range map[int]string{1: "a, and 3 more", 3: "a, b, c, and 1 more", 4: "a, b, c, d", 9: "a, b, c, d"} {
		if got := Some(values, most); got != want {
			t.Errorf("Some(%d) = %q, want %q", most, got, want)
		}
	}
	if !slices.Equal(values, []string{"a", "b", "c", "d"}) {
		t.Errorf("the values have changed: %q", values)
	}
}
