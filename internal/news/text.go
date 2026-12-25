package news

import (
	"fmt"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/report"
)

const (
	perItem  = 10  // vulnerabilities and files that are listed for one repository
	perLook  = 200 // repositories in the table
	maxTexts = 50  // problems
)

// Markdown says for people what is new.
func (n News) Markdown() string {
	var out strings.Builder
	out.WriteString("## News about your packages\n\n")
	switch {
	case len(n.Items) > 0:
		n.table(&out)
	case len(n.Problems) > 0:
		out.WriteString("No news was found, but **not everything could be read**. So there may be some.\n")
	default:
		out.WriteString("Nothing is new.\n")
	}
	if n.Looked > 0 {
		fmt.Fprintf(&out, "\nThis compares the packages of %s with the sources. The oldest list of packages is from %s.\n",
			report.Count(n.Looked, "project"), n.Oldest.UTC().Format(time.DateOnly+" 15:04 UTC"))
	}
	if len(n.Unchecked) > 0 {
		fmt.Fprintf(&out, "\nNot compared, because no run has saved the packages: %s.\n", report.Escape(report.Some(n.Unchecked, perLook)))
	}
	if len(n.Problems) > 0 {
		out.WriteString("\n### What could not be read\n\n")
		for _, problem := range n.Problems[:min(len(n.Problems), maxTexts)] {
			fmt.Fprintf(&out, "- %s\n", report.Escape(problem))
		}
		if more := len(n.Problems) - maxTexts; more > 0 {
			fmt.Fprintf(&out, "- and %d more\n", more)
		}
	}
	return out.String()
}

func (n News) table(out *strings.Builder) {
	out.WriteString("| Repository | What is new |\n| --- | --- |\n")
	for _, item := range n.Items[:min(len(n.Items), perLook)] {
		var lines []string
		for _, finding := range item.Findings {
			lines = append(lines, fmt.Sprintf("%s in %s: %s", report.Link(finding.Advisory.ID, finding.Advisory.URL), report.Code(finding.Component.String()), finding.Why))
		}
		if len(item.Files) > 0 {
			files := make([]string, len(item.Files))
			for i, file := range item.Files {
				files[i] = report.Code(file)
			}
			lines = append(lines, "A push changed "+report.Some(files, perItem))
		}
		if item.Moved {
			lines = append(lines, "The branch has changed, and GitHub does not say which files")
		}
		if more := len(lines) - perItem; more > 0 {
			lines = append(lines[:perItem], fmt.Sprintf("and %d more", more))
		}
		fmt.Fprintf(out, "| %s | %s |\n", report.Escape(item.Repository), strings.Join(lines, "<br>"))
	}
	if more := len(n.Items) - perLook; more > 0 {
		fmt.Fprintf(out, "\nThere is news about %s.\n", report.Count(more, "more repository"))
	}
	fmt.Fprintf(out, "\nTo look into it: %s\n", report.Code(n.Command()))
}
