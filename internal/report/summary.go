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
	counts := report.Severities()
	var parts []string
	for _, severity := range []model.Severity{
		model.SeverityCritical, model.SeverityHigh, model.SeverityMedium, model.SeverityLow, model.SeverityUnknown,
	} {
		if counts[severity] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[severity], severity))
		}
	}
	checked := Count(report.Components, "component") + " in " + Count(len(report.Files), "file")
	switch {
	case len(parts) > 0:
		found := Count(len(report.Findings), "vulnerability")
		if report.Known > 0 {
			found = Count(len(report.Findings), "new vulnerability")
		}
		return fmt.Sprintf("Found %s in %s: %s.", found, checked, strings.Join(parts, ", "))
	case !report.Complete():
		return fmt.Sprintf("The check is incomplete. Nothing was found in the %s that could be checked.", checked)
	case report.Components == 0:
		return "Nothing to check: no supported dependency files or packages were found."
	case report.Known > 0:
		return fmt.Sprintf("No new vulnerabilities in %s.", checked)
	default:
		return fmt.Sprintf("No known vulnerabilities in %s.", checked)
	}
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
