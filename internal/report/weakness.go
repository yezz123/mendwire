package report

import (
	"cmp"
	"fmt"
	"net/url"
	"strings"
	"text/tabwriter"

	"github.com/yezz123/mendwire/internal/model"
)

// OwnFiles is what a check found in the project's own files. What went wrong is
// with the other problems of the report.
type OwnFiles struct {
	// Checked says in words what the tools that finished look for, such as "unsafe
	// workflows". Only for these does finding nothing mean anything.
	Checked  []string                 `json:"checked"`
	Found    []model.Weakness         `json:"found"`
	Accepted []model.AcceptedWeakness `json:"accepted,omitempty"`
	// Known counts what the baseline has too.
	Known int `json:"known,omitempty"`
	// Failing counts what fails the check.
	Failing int `json:"failing"`
}

// ownHeading is above the list, in every format.
const ownHeading = "In the project's own files"

// ownSummary describes the result in one sentence, or returns "" when no tool
// could finish.
func ownSummary(own *OwnFiles) string {
	if own == nil {
		return ""
	}
	fresh := ""
	if own.Known > 0 {
		fresh = "new "
	}
	if len(own.Found) > 0 {
		counts := map[model.Severity]int{}
		for _, weakness := range own.Found {
			counts[weakness.Severity]++
		}
		return fmt.Sprintf("Found %s in the project's own files: %s.", Count(len(own.Found), fresh+"problem"), severities(counts))
	}
	if len(own.Checked) == 0 {
		return ""
	}
	last := len(own.Checked) - 1
	text := own.Checked[last]
	if last > 0 {
		text = strings.Join(own.Checked[:last], ", ") + " or " + text
	}
	return fmt.Sprintf("No %s%s in the project's own files.", fresh, text)
}

// ownCounting says how much of it fails the check, and why.
func ownCounting(report Report) string {
	if report.OwnFiles == nil || len(report.OwnFiles.Found) == 0 {
		return ""
	}
	return countingLine(report.OwnFiles.Failing, fmt.Sprintf("%s or worse, or unrated", report.Threshold))
}

// ownPlace names the place of a weakness.
func ownPlace(found model.Weakness) string {
	name := found.File
	if found.Line > 0 {
		name += fmt.Sprintf(":%d", found.Line)
	}
	if found.Commit != "" {
		name += " in " + found.Commit[:min(len(found.Commit), 7)]
	}
	return name
}

// writeOwn writes one line for each problem, for a terminal.
func writeOwn(out *strings.Builder, own *OwnFiles) {
	if own == nil || len(own.Found) == 0 {
		return
	}
	out.WriteString(ownHeading + "\n")
	table := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	for _, found := range own.Found {
		fmt.Fprintf(table, "  %s\t%s\t%s\t%s\n", found.Severity, Plain(found.ID()), Plain(ownPlace(found)), Shorten(Plain(found.Title), maxSummary))
	}
	_ = table.Flush() // writes to memory
	out.WriteString("\n")
}

// maxPlaces is how many places of one problem a table lists.
const maxPlaces = 10

// FileURL links to a line of a file on GitHub. Without a line, it links to the
// file.
func FileURL(repository, commit, file string, line int) string {
	parts := strings.Split(file, "/")
	for i, part := range parts {
		parts[i] = strings.NewReplacer("(", "%28", ")", "%29").Replace(url.PathEscape(part))
	}
	address := fmt.Sprintf("https://github.com/%s/blob/%s/%s", repository, commit, strings.Join(parts, "/"))
	if line > 0 {
		address += fmt.Sprintf("#L%d", line)
	}
	return address
}

// Weaknesses writes a table with one row for each rule. The weaknesses have to
// be sorted. Without a repository, their places are no links.
func Weaknesses(repository, commit string, found []model.Weakness) string {
	var out strings.Builder
	out.WriteString("| Severity | Problem | Where |\n| --- | --- | --- |\n")
	for start := 0; start < len(found); {
		first, end := found[start], start
		var places []string
		for ; end < len(found) && found[end].ID() == first.ID() && found[end].Severity == first.Severity; end++ {
			if len(places) < maxPlaces {
				at := found[end]
				if repository == "" {
					places = append(places, Code(ownPlace(at)))
					continue
				}
				places = append(places, Link(ownPlace(at), FileURL(repository, cmp.Or(at.Commit, commit), at.File, at.Line)))
			}
		}
		where := strings.Join(places, ", ")
		if more := end - start - len(places); more > 0 {
			where += fmt.Sprintf(" and %d more", more)
		}
		fmt.Fprintf(&out, "| %s | %s: %s | %s |\n", first.Severity, Link(first.ID(), first.URL), Escape(Shorten(first.Title, 200)), where)
		start = end
	}
	return out.String()
}
