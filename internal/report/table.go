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
	writeOwn(&out, report.OwnFiles)
	writeAI(&out, report.AI)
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
