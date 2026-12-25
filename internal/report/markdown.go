package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/scan"
)

// maxMarkdownRows keeps job summaries and issues below GitHub's size limits.
const maxMarkdownRows = 100

// Markdown writes a report for a job summary or an issue.
func Markdown(w io.Writer, report Report) error {
	var out strings.Builder
	fmt.Fprintf(&out, "## Mendwire: %s\n\n%s\n", Escape(report.Target), summary(report))
	for _, line := range footnotes(report) {
		fmt.Fprintf(&out, "%s\n", line)
	}
	writeRows(&out, rows(report.Findings))
	if own := report.OwnFiles; own != nil && len(own.Found) > 0 {
		fmt.Fprintf(&out, "\n### %s\n\n%s", ownHeading, Weaknesses("", "", own.Found))
	}
	writeAITable(&out, report.AI)
	writeList(&out, "Urgent according to Zero Wire", urgent(report.Findings), func(finding model.Finding) string {
		return fmt.Sprintf("%s: %s", Link(finding.Advisory.ID, finding.Advisory.Briefing), Escape(finding.Advisory.Summary))
	})
	writeList(&out, "Used by attackers, according to CISA", exploited(report.Findings), func(finding model.Finding) string {
		advisory := finding.Advisory
		known := joinNonEmpty(", ", joinNonEmpty(" ", "listed", advisory.Exploited.Added), threatScore(advisory))
		return fmt.Sprintf("%s in %s: %s (%s)", Link(advisory.ID, advisory.URL), Code(finding.Component.String()), Escape(advisory.Summary), Escape(known))
	})
	writeList(&out, "Check by hand", report.Notices, func(notice model.Notice) string {
		return fmt.Sprintf("%s: %s %s", Link(notice.Title, notice.URL), Escape(notice.Detail), Escape(notice.Path))
	})
	writeList(&out, "Problems", report.Problems, Escape)
	writeList(&out, "Not added", report.Gaps, Escape)
	_, err := io.WriteString(w, out.String())
	return err
}

// writeRows writes a table with a row for each component.
func writeRows(out *strings.Builder, components []*row) {
	if len(components) == 0 {
		return
	}
	out.WriteString("\n| Severity | Component | Update to | Advisories | Where |\n| --- | --- | --- | --- | --- |\n")
	for _, row := range components[:min(len(components), maxMarkdownRows)] {
		target := "no fix yet"
		if fix := scan.RequiredVersion(row.findings); fix != "" {
			target = Code(fix)
		}
		where := Escape(Shorten(strings.Join(row.places, ", "), 120))
		if row.development {
			where += " (development only)"
		}
		fmt.Fprintf(out, "| %s | %s | %s | %s | %s |\n",
			row.severity(), Code(row.component.String()), target, advisoryLinks(row.findings, 5), where)
	}
	if more := len(components) - maxMarkdownRows; more > 0 {
		fmt.Fprintf(out, "\n%d more components are left out here.\n", more)
	}
}

// writeList writes a section with a line for each item, or nothing without
// items.
func writeList[T any](out *strings.Builder, title string, items []T, line func(T) string) {
	if len(items) == 0 {
		return
	}
	fmt.Fprintf(out, "\n### %s\n\n", title)
	for _, item := range items {
		fmt.Fprintf(out, "- %s\n", line(item))
	}
}

func advisoryLinks(findings []model.Finding, limit int) string {
	var links []string
	for i, finding := range findings {
		if i == limit {
			links = append(links, fmt.Sprintf("and %d more", len(findings)-i))
			break
		}
		link := Link(finding.Advisory.ID, finding.Advisory.URL)
		if known := threat(finding.Advisory); known != "" {
			link += " (" + Escape(known) + ")"
		}
		links = append(links, link)
	}
	return strings.Join(links, ", ")
}
