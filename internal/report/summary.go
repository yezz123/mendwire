package report

import (
	"fmt"
	"strings"

	"github.com/yezz123/mendwire/internal/model"
)

// Verdict says in a sentence or two what was found, and how much of it counts. It
// holds no text from outside.
func Verdict(report Report) string {
	if len(report.Findings) == 0 {
		return summary(report)
	}
	return summary(report) + " " + counting(report)
}

// summary describes the result in one sentence.
func summary(report Report) string {
	files := Count(len(report.Files), "file")
	where := "" // when only another tool found something
	if report.Components > 0 {
		where = " in " + Count(report.Components, "component") + " in " + files
	}
	switch {
	case len(report.Findings) > 0:
		noun := "vulnerability"
		if report.Known > 0 {
			noun = "new vulnerability"
		}
		return fmt.Sprintf("Found %s%s: %s.", Count(len(report.Findings), noun), where, severities(report))
	case !report.Complete() && report.Components == 0:
		return "The check is incomplete. Nothing could be checked."
	case !report.Complete():
		return "The check is incomplete. Nothing was found" + where + "."
	case report.Known > 0:
		return "No new vulnerabilities" + where + "."
	case report.Components > 0:
		return "No known vulnerabilities" + where + "."
	case report.Reports > 0:
		return "No known vulnerabilities in the report of the other tool. Mendwire itself found nothing to check."
	case len(report.Files) > 0:
		return fmt.Sprintf("Nothing was checked in %s.", files)
	default:
		return "Nothing to check: no supported dependency files or packages were found."
	}
}

// severities counts the findings of each severity, the worst first.
func severities(report Report) string {
	counts := report.Severities()
	var parts []string
	for _, severity := range []model.Severity{
		model.SeverityCritical, model.SeverityHigh, model.SeverityMedium, model.SeverityLow, model.SeverityUnknown,
	} {
		if counts[severity] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[severity], severity))
		}
	}
	return strings.Join(parts, ", ")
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

// scopes counts the findings in what the project runs and those only in
// development, or returns "" when no file told.
func scopes(findings []model.Finding) string {
	counts := map[model.Scope]int{}
	for _, finding := range findings {
		counts[finding.Component.Scope]++
	}
	if counts[model.ScopeRuntime]+counts[model.ScopeDevelopment] == 0 {
		return ""
	}
	line := fmt.Sprintf("%d in what the project runs, %d only in tools for development, tests or docs",
		counts[model.ScopeRuntime], counts[model.ScopeDevelopment])
	if counts[""] > 0 {
		line += fmt.Sprintf(", %d in files that do not say", counts[""])
	}
	return line + "."
}
