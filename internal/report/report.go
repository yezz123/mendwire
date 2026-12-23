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
	// Folder is where the scanned folder is in its repository, such as
	// "services/web", or "" for the root and for a folder outside of one.
	Folder string `json:"-"`
	// Threshold is the lowest severity that fails the check.
	Threshold model.Severity `json:"fail_on"`
	// IgnoreUnfixed is true when findings without a fix do not count.
	IgnoreUnfixed bool `json:"ignore_unfixed"`
	// Failing counts the findings that fail the check.
	Failing int `json:"failing"`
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

// JSON writes the whole report. Without files or findings, it writes empty
// lists, because null breaks a script that loops over them.
func JSON(w io.Writer, report Report) error {
	if report.Files == nil {
		report.Files = []string{}
	}
	if report.Findings == nil {
		report.Findings = []model.Finding{}
	}
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	encoder.SetEscapeHTML(false)
	return encoder.Encode(report)
}

// Verdict says in two sentences what was found, and how much of it counts. It
// holds no text from outside.
func Verdict(report Report) string { return summary(report) + " " + counting(report) }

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
	if advisory.Exploited == nil {
		return threatScore(advisory)
	}
	return joinNonEmpty(", ", "exploited", threatScore(advisory))
}

// threatScore formats the EPSS score of an advisory, or returns "".
func threatScore(advisory model.Advisory) string {
	if advisory.EPSS == nil {
		return ""
	}
	return "EPSS " + percent(advisory.EPSS.Score)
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

// urgent returns one finding for each briefing about an advisory.
func urgent(findings []model.Finding) []model.Finding {
	return distinct(findings, func(advisory model.Advisory) string {
		if advisory.Briefing == "" {
			return ""
		}
		return advisory.ID + " " + advisory.Briefing
	})
}

// exploited returns one finding for each advisory that attackers are known to
// use.
func exploited(findings []model.Finding) []model.Finding {
	return distinct(findings, func(advisory model.Advisory) string {
		if advisory.Exploited == nil {
			return ""
		}
		return advisory.ID
	})
}

// distinct returns the first finding for each key, and none for an empty key.
func distinct(findings []model.Finding, key func(model.Advisory) string) []model.Finding {
	var first []model.Finding
	seen := map[string]bool{"": true}
	for _, finding := range findings {
		if key := key(finding.Advisory); !seen[key] {
			seen[key] = true
			first = append(first, finding)
		}
	}
	return first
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

// severity returns the highest severity of the row. The first finding can have
// a lower one, because what Zero Wire calls urgent comes first.
func (r *row) severity() model.Severity {
	highest := model.SeverityUnknown
	for _, finding := range r.findings {
		highest = max(highest, finding.Advisory.Severity)
	}
	return highest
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
