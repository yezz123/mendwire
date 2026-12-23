// Package report writes scan results for people and for other tools.
//
// Advisory text comes from outside, so every format removes or escapes what
// could act on the reader: terminal control codes, Markdown and HTML, and
// @mentions that would notify strangers.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/scan"
)

// Report is a scan result together with the verdict on it.
type Report struct {
	scan.Result
	// Target names what was scanned.
	Target string `json:"target"`
	// Threshold is the lowest severity that fails the check.
	Threshold model.Severity `json:"fail_on"`
	// Failing counts the findings that fail the check.
	Failing int `json:"failing"`
	// FailingWorkflows counts the workflow findings that fail the check. Every
	// secret fails it.
	FailingWorkflows int `json:"failing_workflows,omitempty"`
	// Tool is the Mendwire version.
	Tool string `json:"tool_version"`
}

// Writer writes a report in one format.
type Writer func(io.Writer, Report) error

var writers = map[string]Writer{
	"table":    Table,
	"json":     JSON,
	"markdown": Markdown,
	"sarif":    SARIF,
}

// Formats lists the supported format names.
func Formats() []string { return []string{"table", "json", "markdown", "sarif"} }

// For returns the writer for a format name.
func For(format string) (Writer, error) {
	if writer, ok := writers[format]; ok {
		return writer, nil
	}
	return nil, fmt.Errorf("unknown format %q: use one of %s", format, strings.Join(Formats(), ", "))
}

// JSON writes the whole report.
func JSON(w io.Writer, report Report) error {
	if report.Findings == nil {
		report.Findings = []model.Finding{} // consumers can rely on a list
	}
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	encoder.SetEscapeHTML(false)
	return encoder.Encode(report)
}

// summary describes the result in one sentence.
func summary(report Report) string {
	counts := map[model.Severity]int{}
	for _, finding := range report.Findings {
		counts[finding.Advisory.Severity]++
	}
	var parts []string
	for _, severity := range []model.Severity{
		model.SeverityCritical, model.SeverityHigh, model.SeverityMedium, model.SeverityLow, model.SeverityUnknown,
	} {
		if counts[severity] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[severity], severity))
		}
	}
	checked := count(report.Components, "component") + " in " + count(len(report.Files), "file")
	switch {
	case len(parts) > 0:
		return fmt.Sprintf("Found %s in %s: %s.", count(len(report.Findings), "vulnerability"), checked, strings.Join(parts, ", "))
	case !report.Complete():
		return fmt.Sprintf("The check is incomplete. Nothing was found in the %s that could be checked.", checked)
	case report.Components == 0:
		return "Nothing to check: no supported dependency files or packages were found."
	default:
		return fmt.Sprintf("No known vulnerabilities in %s.", checked)
	}
}

func count(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	if stem, ok := strings.CutSuffix(noun, "y"); ok {
		noun = stem + "ie"
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// place renders a file and, when it is known, the line in it.
func place(path string, line int) string {
	if line > 0 {
		return fmt.Sprintf("%s:%d", path, line)
	}
	return path
}

// inspected reports whether the tool finished its check.
func inspected(report Report, tool string) bool { return slices.Contains(report.Inspected, tool) }

// others describes what Gitleaks and zizmor found, one line for each tool
// that ran or left findings.
func others(report Report) []string {
	var lines []string
	switch {
	case len(report.Secrets) > 0:
		lines = append(lines, fmt.Sprintf("Found %s in the code. Every secret counts against this check.", count(len(report.Secrets), "secret")))
	case inspected(report, "gitleaks"):
		lines = append(lines, "Gitleaks found no secrets in the code.")
	}
	switch {
	case len(report.Workflows) > 0:
		counts := map[model.Severity]int{}
		for _, workflow := range report.Workflows {
			counts[workflow.Severity]++
		}
		var parts []string
		for _, severity := range []model.Severity{model.SeverityHigh, model.SeverityMedium, model.SeverityLow, model.SeverityUnknown} {
			if counts[severity] > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", counts[severity], severity))
			}
		}
		lines = append(lines, fmt.Sprintf("Found %s in the GitHub workflows: %s. %d of them count against this check (%s or worse, or unrated).",
			count(len(report.Workflows), "unsafe place"), strings.Join(parts, ", "), report.FailingWorkflows, report.Threshold))
	case inspected(report, "zizmor"):
		lines = append(lines, "zizmor found nothing unsafe in the GitHub workflows.")
	}
	return lines
}

// location renders where a component is declared.
func location(component model.Component) string {
	if component.Line > 0 {
		return fmt.Sprintf("%s:%d", component.Path, component.Line)
	}
	return component.Path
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

// threat describes what is known about attacks on an advisory, or returns ""
// when nothing is.
func threat(advisory model.Advisory) string {
	var parts []string
	if advisory.Exploited != nil {
		parts = append(parts, "exploited")
	}
	if advisory.EPSS != nil {
		parts = append(parts, "EPSS "+percent(advisory.EPSS.Score))
	}
	return strings.Join(parts, ", ")
}

// percent formats a share from 0 to 1.
func percent(share float64) string {
	switch {
	case share >= 0.095:
		return fmt.Sprintf("%.0f%%", share*100)
	case share >= 0.001:
		return fmt.Sprintf("%.1f%%", share*100)
	default:
		return "<0.1%"
	}
}

// exploited returns one finding for each advisory that attackers are known to
// use.
func exploited(findings []model.Finding) []model.Finding {
	var listed []model.Finding
	seen := map[string]bool{}
	for _, finding := range findings {
		if finding.Advisory.Exploited != nil && !seen[finding.Advisory.ID] {
			seen[finding.Advisory.ID] = true
			listed = append(listed, finding)
		}
	}
	return listed
}

// row gathers the findings one upgrade would resolve.
type row struct {
	component model.Component
	places    []string
	findings  []model.Finding
	// development is true when every place uses the component only in
	// development.
	development bool
}

// rows groups findings by component, most pressing first.
func rows(findings []model.Finding) []*row {
	var ordered []*row
	index := map[string]*row{}
	for _, finding := range findings {
		key := finding.Component.Key()
		if index[key] == nil {
			index[key] = &row{component: finding.Component, development: true}
			ordered = append(ordered, index[key])
		}
		current := index[key]
		current.development = current.development && finding.Component.Scope == model.ScopeDevelopment
		if place := location(finding.Component); !slices.Contains(current.places, place) {
			current.places = append(current.places, place)
		}
		if !slices.ContainsFunc(current.findings, func(other model.Finding) bool { return other.Advisory.ID == finding.Advisory.ID }) {
			current.findings = append(current.findings, finding)
		}
	}
	return ordered
}
