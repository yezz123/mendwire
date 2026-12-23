package report

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/yezz123/mendwire/internal/model"
)

const maxSummary = 90

// Table writes a report for a terminal.
func Table(w io.Writer, report Report) error {
	var out strings.Builder
	for _, row := range rows(report.Findings) {
		where := Plain(strings.Join(row.places, ", "))
		if row.development {
			where += "  (development only)"
		}
		fmt.Fprintf(&out, "%s  %s\n", Plain(row.component.String()), where)
		writeAdvisories(&out, row.findings)
		out.WriteString("\n")
	}
	if listed := urgent(report.Findings); len(listed) > 0 {
		out.WriteString("! Zero Wire lists these as urgent:\n")
		for _, finding := range listed {
			fmt.Fprintf(&out, "  %s %s\n", Plain(finding.Advisory.ID), Plain(finding.Advisory.Briefing))
		}
		out.WriteString("\n")
	}
	if used := exploited(report.Findings); len(used) > 0 {
		out.WriteString("Attackers already use these, according to CISA:\n")
		for _, finding := range used {
			fmt.Fprintf(&out, "  %s  %s\n", Plain(finding.Advisory.ID), Plain(joinNonEmpty(" ", "listed", finding.Advisory.Exploited.Added)))
		}
		out.WriteString("\n")
	}
	for _, notice := range report.Notices {
		fmt.Fprintf(&out, "note: %s\n  %s\n", Plain(joinNonEmpty(": ", notice.Path, notice.Title)), Plain(joinNonEmpty(" ", notice.Detail, notice.URL)))
	}
	for _, problem := range report.Problems {
		fmt.Fprintf(&out, "problem: %s\n", Plain(problem))
	}
	for _, gap := range report.Gaps {
		fmt.Fprintf(&out, "not added: %s\n", Plain(gap))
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

// writeAdvisories writes the advisories of one component in columns.
func writeAdvisories(out *strings.Builder, findings []model.Finding) {
	table := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	for _, finding := range findings {
		advisory := finding.Advisory
		mark := " "
		if advisory.Briefing != "" {
			mark = "!"
		}
		fixed := "no fix yet"
		if finding.FixedVersion != "" {
			fixed = "fixed in " + finding.FixedVersion
		}
		text := Plain(advisory.Summary)
		if known := threat(advisory); known != "" {
			text = "(" + known + ") " + text
		}
		fmt.Fprintf(table, "%s %s\t%s\t%s\t%s\n", mark, advisory.Severity, Plain(advisory.ID), Plain(fixed), Shorten(text, maxSummary))
	}
	_ = table.Flush() // writes to memory
}

func counting(report Report) string {
	count := "count"
	if report.Failing == 1 {
		count = "counts"
	}
	rule := fmt.Sprintf("%s or worse, unrated, or urgent", report.Threshold)
	if report.IgnoreUnfixed {
		rule += "; only with a fix"
	}
	return fmt.Sprintf("%d of them %s against this check (%s).", report.Failing, count, rule)
}

func footnotes(report Report) []string {
	var lines []string
	if len(report.Findings) > 0 {
		lines = append(lines, counting(report))
	}
	if line := scopes(report.Findings); line != "" {
		lines = append(lines, line)
	}
	if report.Known > 0 {
		lines = append(lines, fmt.Sprintf("%s in the baseline too, and not listed here.", Count(report.Known, "vulnerability")))
	}
	if len(report.Ignored) > 0 {
		lines = append(lines, fmt.Sprintf("%s accepted in the configuration.", Count(len(report.Ignored), "finding")))
	}
	if report.Private > 0 {
		lines = append(lines, fmt.Sprintf("%s skipped as private.", Count(report.Private, "package")))
	}
	if !report.Complete() {
		lines = append(lines, "The check is incomplete because of the problems in this report.")
	}
	if len(report.Undecided) > 0 {
		lines = append(lines, "The check is incomplete because the list of vulnerabilities that attackers use could not be read. A finding on that list fails the check, whatever its rating.")
	}
	if len(report.Gaps) > 0 && len(report.Findings) > 0 {
		lines = append(lines, `Some findings may lack what is known about attacks on them. See "not added" in this report.`)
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
