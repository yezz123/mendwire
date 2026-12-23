package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/version"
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
	grouped := rows(report.Findings)
	if len(grouped) > 0 {
		out.WriteString("\n| Severity | Component | Update to | Advisories | Where |\n| --- | --- | --- | --- | --- |\n")
	}
	for i, row := range grouped {
		if i == maxMarkdownRows {
			fmt.Fprintf(&out, "\n%d more components are left out here.\n", len(grouped)-i)
			break
		}
		target := "no fix yet"
		if fix := RequiredVersion(row.findings); fix != "" {
			target = Code(fix)
		}
		where := Escape(shorten(strings.Join(row.places, ", "), 120))
		if row.development {
			where += " (development only)"
		}
		fmt.Fprintf(&out, "| %s | %s | %s | %s | %s |\n",
			row.findings[0].Advisory.Severity, Code(row.component.String()), target,
			advisoryLinks(row.findings, 5), where)
	}
	if urgent := briefings(report.Findings); len(urgent) > 0 {
		out.WriteString("\n### Urgent according to Zero Wire\n\n")
		seen := map[string]bool{}
		for _, finding := range report.Findings {
			if url := finding.Advisory.Briefing; url != "" && !seen[finding.Advisory.ID] {
				seen[finding.Advisory.ID] = true
				fmt.Fprintf(&out, "- %s: %s\n", Link(finding.Advisory.ID, url), Escape(finding.Advisory.Summary))
			}
		}
	}
	if used := exploited(report.Findings); len(used) > 0 {
		out.WriteString("\n### Used by attackers, according to CISA\n\n")
		for _, finding := range used {
			fmt.Fprintf(&out, "- %s in %s: %s (%s)\n", Link(finding.Advisory.ID, finding.Advisory.URL), Code(finding.Component.String()),
				Escape(finding.Advisory.Summary), Escape(joinNonEmpty(", ", joinNonEmpty(" ", "listed", finding.Advisory.Exploited.Added), threatScore(finding.Advisory))))
		}
	}
	if len(report.Secrets) > 0 {
		out.WriteString("\n### Secrets in the code\n\nGitleaks found them. The secrets themselves are not shown.\n\n| Rule | Where |\n| --- | --- |\n")
		for i, secret := range report.Secrets {
			if i == maxMarkdownRows {
				fmt.Fprintf(&out, "\n%d more secrets are left out here.\n", len(report.Secrets)-i)
				break
			}
			fmt.Fprintf(&out, "| %s | %s |\n", Escape(secret.Rule), Code(place(secret.Path, secret.Line)))
		}
	}
	if len(report.Workflows) > 0 {
		out.WriteString("\n### Unsafe GitHub workflows\n\n| Severity | Rule | Where | What zizmor found |\n| --- | --- | --- | --- |\n")
		for i, workflow := range report.Workflows {
			if i == maxMarkdownRows {
				fmt.Fprintf(&out, "\n%d more places are left out here.\n", len(report.Workflows)-i)
				break
			}
			fmt.Fprintf(&out, "| %s | %s | %s | %s |\n", workflow.Severity, Link(workflow.Rule, workflow.URL),
				Code(place(workflow.Path, workflow.Line)), Escape(workflow.Description))
		}
	}
	if len(report.Notices) > 0 {
		out.WriteString("\n### Check by hand\n\n")
		for _, notice := range report.Notices {
			fmt.Fprintf(&out, "- %s: %s %s\n", Link(notice.Title, notice.URL), Escape(notice.Detail), Escape(notice.Path))
		}
	}
	if len(report.Problems) > 0 {
		out.WriteString("\n### Problems\n\n")
		for _, problem := range report.Problems {
			fmt.Fprintf(&out, "- %s\n", Escape(problem))
		}
	}
	if len(report.Gaps) > 0 {
		out.WriteString("\n### Not added\n\n")
		for _, gap := range report.Gaps {
			fmt.Fprintf(&out, "- %s\n", Escape(gap))
		}
	}
	_, err := io.WriteString(w, out.String())
	return err
}

// threatScore formats the EPSS score of an advisory, or returns "".
func threatScore(advisory model.Advisory) string {
	if advisory.EPSS == nil {
		return ""
	}
	return "EPSS " + percent(advisory.EPSS.Score)
}

// RequiredVersion returns the version that resolves every finding that has a
// fix, or "" when none has.
func RequiredVersion(findings []model.Finding) string {
	required := ""
	for _, finding := range findings {
		if finding.FixedVersion != "" && (required == "" || version.Compare(finding.FixedVersion, required) > 0) {
			required = finding.FixedVersion
		}
	}
	return required
}

func advisoryLinks(findings []model.Finding, limit int) string {
	var links []string
	for i, finding := range findings {
		if i == limit {
			links = append(links, fmt.Sprintf("and %d more", len(findings)-i))
			break
		}
		links = append(links, Link(finding.Advisory.ID, finding.Advisory.URL))
	}
	return strings.Join(links, ", ")
}
