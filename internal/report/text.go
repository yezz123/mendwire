package report

import (
	"cmp"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"unicode"
	"unicode/utf8"

	"github.com/yezz123/mendwire/internal/model"
)

const maxSummary = 90

// Table writes a report for a terminal.
func Table(w io.Writer, report Report) error {
	var out strings.Builder
	for _, row := range rows(report.Findings) {
		where := plain(strings.Join(row.places, ", "))
		if row.development {
			where += "  (development only)"
		}
		fmt.Fprintf(&out, "%s  %s\n", plain(row.component.String()), where)
		table := tabwriter.NewWriter(&out, 0, 0, 2, ' ', 0)
		for _, finding := range row.findings {
			fixed := "no fix yet"
			if finding.FixedVersion != "" {
				fixed = "fixed in " + finding.FixedVersion
			}
			mark := " "
			if finding.Advisory.Briefing != "" {
				mark = "!"
			}
			text := plain(finding.Advisory.Summary)
			if known := threat(finding.Advisory); known != "" {
				text = "(" + known + ") " + text
			}
			fmt.Fprintf(table, "%s %s\t%s\t%s\t%s\n", mark, finding.Advisory.Severity,
				plain(finding.Advisory.ID), plain(fixed), shorten(text, maxSummary))
		}
		_ = table.Flush() // writes to memory
		out.WriteString("\n")
	}
	if briefed := briefings(report.Findings); len(briefed) > 0 {
		out.WriteString("! Zero Wire lists these as urgent:\n")
		for _, line := range briefed {
			fmt.Fprintf(&out, "  %s\n", plain(line))
		}
		out.WriteString("\n")
	}
	if used := exploited(report.Findings); len(used) > 0 {
		out.WriteString("Attackers already use these, according to CISA:\n")
		for _, finding := range used {
			fmt.Fprintf(&out, "  %s  %s\n", plain(finding.Advisory.ID), plain(joinNonEmpty(" ", "listed", finding.Advisory.Exploited.Added)))
		}
		out.WriteString("\n")
	}
	if len(report.Secrets) > 0 {
		out.WriteString("Secrets in the code, found by Gitleaks. The secrets themselves are not shown:\n")
		table := tabwriter.NewWriter(&out, 0, 0, 2, ' ', 0)
		for _, secret := range report.Secrets {
			fmt.Fprintf(table, "  %s\t%s\n", plain(place(secret.Path, secret.Line)), plain(secret.Rule))
		}
		_ = table.Flush() // writes to memory
		out.WriteString("\n")
	}
	if len(report.Workflows) > 0 {
		out.WriteString("Unsafe GitHub workflows, found by zizmor:\n")
		table := tabwriter.NewWriter(&out, 0, 0, 2, ' ', 0)
		for _, workflow := range report.Workflows {
			fmt.Fprintf(table, "  %s\t%s\t%s\t%s\n", workflow.Severity, plain(workflow.Rule),
				plain(place(workflow.Path, workflow.Line)), shorten(plain(workflow.Description), maxSummary))
		}
		_ = table.Flush() // writes to memory
		out.WriteString("\n")
	}
	for _, notice := range report.Notices {
		fmt.Fprintf(&out, "note: %s\n  %s\n", plain(joinNonEmpty(": ", notice.Path, notice.Title)), plain(joinNonEmpty(" ", notice.Detail, notice.URL)))
	}
	for _, problem := range report.Problems {
		fmt.Fprintf(&out, "problem: %s\n", plain(problem))
	}
	for _, gap := range report.Gaps {
		fmt.Fprintf(&out, "not added: %s\n", plain(gap))
	}
	if len(report.Notices)+len(report.Problems)+len(report.Gaps) > 0 {
		out.WriteString("\n")
	}
	fmt.Fprintln(&out, summary(report))
	for _, line := range footnotes(report) {
		fmt.Fprintln(&out, line)
	}
	_, err := io.WriteString(w, out.String())
	return err
}

func footnotes(report Report) []string {
	var lines []string
	if len(report.Findings) > 0 {
		lines = append(lines, fmt.Sprintf("%d of them count against this check (%s or worse, unrated, or urgent).", report.Failing, report.Threshold))
	}
	if line := scopes(report.Findings); line != "" {
		lines = append(lines, line)
	}
	lines = append(lines, others(report)...)
	if len(report.Ignored) > 0 {
		lines = append(lines, fmt.Sprintf("%s accepted in the configuration.", count(len(report.Ignored), "finding")))
	}
	if report.Private > 0 {
		lines = append(lines, fmt.Sprintf("%s skipped as private.", count(report.Private, "package")))
	}
	if !report.Complete() {
		lines = append(lines, "The check is incomplete because of the problems listed above.")
	}
	if len(report.Gaps) > 0 && len(report.Findings) > 0 {
		lines = append(lines, "Some findings may lack what is known about attacks on them, as listed above.")
	}
	return lines
}

func briefings(findings []model.Finding) []string {
	var lines []string
	seen := map[string]bool{}
	for _, finding := range findings {
		line := finding.Advisory.ID + "  " + finding.Advisory.Briefing
		if finding.Advisory.Briefing != "" && !seen[line] {
			seen[line] = true
			lines = append(lines, line)
		}
	}
	return lines
}

func joinNonEmpty(separator string, parts ...string) string {
	var kept []string
	for _, part := range parts {
		if part != "" {
			kept = append(kept, part)
		}
	}
	return strings.Join(kept, separator)
}

// plain drops control and invisible formatting characters and joins the text
// into one line.
func plain(text string) string {
	return strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		switch {
		case r == '\n', r == '\t', r == '\r':
			return ' '
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r), r == utf8.RuneError:
			return -1
		}
		return r
	}, text)), " ")
}

func shorten(text string, limit int) string {
	if runes := []rune(text); len(runes) > limit {
		return string(runes[:limit-1]) + "…"
	}
	return text
}

var markdownEscapes = strings.NewReplacer(
	`\`, `\\`, "`", "\\`", "*", `\*`, "_", `\_`, "[", `\[`, "]", `\]`, "|", `\|`, "~", `\~`,
	"<", "&lt;", ">", "&gt;", "&", "&amp;",
	"@", "@\u200b", "#", "#\u200b", // a zero-width space stops mentions and issue links
)

// Escape makes outside text safe to place in Markdown.
func Escape(text string) string { return markdownEscapes.Replace(plain(text)) }

// Link renders a Markdown link, or only the text when the address is not a
// plain HTTPS URL.
func Link(text, url string) string {
	if !strings.HasPrefix(url, "https://") || strings.ContainsAny(url, " \t\r\n()<>\"`") {
		return Escape(text)
	}
	return "[" + Escape(text) + "](" + url + ")"
}

// Code renders text as inline code, which keeps versions and names literal.
func Code(text string) string {
	return "`" + strings.NewReplacer("`", "'", "|", "/").Replace(plain(cmp.Or(text, "?"))) + "`"
}

// Block shows a text literally, with a fence longer than any inside.
func Block(language, text string) string {
	fence := "```"
	for strings.Contains(text, fence) {
		fence += "`"
	}
	return fence + language + "\n" + strings.ToValidUTF8(strings.Trim(text, "\n"), "") + "\n" + fence
}
