package pipeline

import (
	"fmt"
	"io"
	"strings"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/report"
	"github.com/yezz123/mendwire/internal/triage"
)

// Summary writes an overview of a run in Markdown.
func Summary(w io.Writer, cfg config.Config, results bundle.Bundle) error {
	var out strings.Builder
	fmt.Fprintf(&out, "## Mendwire run\n\nRepositories checked: %d. Time: %s. Mode: %s.\n\n",
		len(results.Repositories), results.FinishedAt.Sub(results.StartedAt).Round(1e9), cfg.Mode)
	out.WriteString("| Repository | Critical | High | Medium | Low | Needs action | New updates |\n| --- | ---: | ---: | ---: | ---: | ---: | ---: |\n")
	for _, repository := range results.Repositories {
		if repository.Error != "" && len(repository.Scan.Findings) == 0 {
			fmt.Fprintf(&out, "| %s | could not be checked | | | | | |\n", report.Escape(repository.Name))
			continue
		}
		counts := map[model.Severity]int{}
		for _, finding := range repository.Scan.Findings {
			counts[finding.Advisory.Severity]++
		}
		ready := 0
		for _, item := range repository.Fixes {
			if item.Patch != "" {
				ready++
			}
		}
		fmt.Fprintf(&out, "| %s | %d | %d | %d | %d | %d | %d |\n", report.Escape(repository.Name),
			counts[model.SeverityCritical], counts[model.SeverityHigh], counts[model.SeverityMedium], counts[model.SeverityLow],
			len(repository.Scan.Failing(cfg.Threshold(), cfg.IgnoreUnfixed)), ready)
	}
	if cost := results.CostUSD(); cost > 0 {
		fmt.Fprintf(&out, "\nThe agent cost $%.2f.\n", cost)
	}
	for _, repository := range results.Repositories {
		writeDetails(&out, cfg, repository)
	}
	_, err := io.WriteString(w, out.String())
	return err
}

func testResult(tests bundle.Tests) string {
	if tests.After == bundle.TestsFailed && tests.Before == bundle.TestsFailed {
		return "failed, also without the update"
	}
	return string(tests.After)
}

func writeDetails(out *strings.Builder, cfg config.Config, repository bundle.Repository) {
	if repository.Error != "" {
		fmt.Fprintf(out, "\n### %s\n\n**Problem:** %s\n", report.Escape(repository.Name), report.Escape(repository.Error))
		return
	}
	failing := repository.Scan.Failing(cfg.Threshold(), cfg.IgnoreUnfixed)
	if len(failing)+len(repository.Fixes)+len(repository.Scan.Problems)+len(repository.Scan.Gaps)+len(repository.Triage.Answers)+len(repository.Triage.Problems)+
		len(repository.Weaknesses.Found)+len(repository.Weaknesses.Problems) == 0 {
		return
	}
	fmt.Fprintf(out, "\n### %s\n\n", report.Escape(repository.Name))
	for _, problem := range repository.Scan.Problems {
		fmt.Fprintf(out, "- **Problem:** %s\n", report.Escape(problem))
	}
	for _, problem := range repository.Weaknesses.Problems {
		fmt.Fprintf(out, "- **Problem:** %s\n", report.Escape(problem))
	}
	for _, gap := range repository.Scan.Gaps {
		fmt.Fprintf(out, "- **Not added:** %s\n", report.Escape(gap))
	}
	if len(repository.Weaknesses.Found) > 0 {
		fmt.Fprintf(out, "In the project's own files:\n\n%s\n", report.Weaknesses(repository.Name, repository.Commit, repository.Weaknesses.Found))
	}
	writeTriage(out, repository)
	if len(repository.Fixes) > 0 {
		out.WriteString("| Update | To | Result | Tests |\n| --- | --- | --- | --- |\n")
		for _, item := range repository.Fixes {
			result := string(item.Outcome.Status)
			if item.Agent != nil && item.Agent.Error == "" && item.Patch != "" && !item.Plan.Workaround {
				result += ", with changes by the agent"
			}
			to := item.Outcome.Version(item.Plan)
			if item.Plan.Workaround {
				to = "workaround for " + item.Plan.Findings[0].Advisory.ID
			}
			if item.Skipped != "" {
				fmt.Fprintf(out, "| %s | %s | %s | |\n", report.Code(item.Plan.Name), report.Code(to), report.Escape(item.Skipped))
				continue
			}
			if item.Patch == "" {
				reason, _, _ := strings.Cut(item.Outcome.Detail, "\n")
				result += ": " + report.Escape(reason)
			}
			fmt.Fprintf(out, "| %s | %s | %s | %s |\n", report.Code(item.Plan.Name), report.Code(to), result, testResult(item.Tests))
		}
		if repository.Postponed > 0 {
			fmt.Fprintf(out, "\n%d more updates wait for a later run.\n", repository.Postponed)
		}
		return
	}
	const limit = 15
	seen := map[string]bool{}
	for _, finding := range failing {
		line := fmt.Sprintf("- %s %s in %s", finding.Advisory.Severity, report.Link(finding.Advisory.ID, finding.Advisory.URL), report.Code(finding.Component.String()))
		if finding.FixedVersion != "" {
			line += ", fixed in " + report.Code(finding.FixedVersion)
		}
		if finding.Advisory.Briefing != "" {
			line += " (" + report.Link("urgent", finding.Advisory.Briefing) + ")"
		}
		if seen[line] {
			continue
		}
		if len(seen) == limit {
			out.WriteString("- and more, listed in the run's artifact\n")
			break
		}
		seen[line] = true
		out.WriteString(line + "\n")
	}
}

// writeTriage lists the agent's answers, the most urgent first.
func writeTriage(out *strings.Builder, repository bundle.Repository) {
	for _, problem := range repository.Triage.Problems {
		fmt.Fprintf(out, "- **Triage:** %s\n", report.Escape(problem))
	}
	decided := triage.Decisions(repository.Scan.Findings, repository.Triage.Answers)
	if len(decided) > 0 {
		out.WriteString("\n| Priority | Vulnerability | Affects the project | Why |\n| --- | --- | --- | --- |\n")
	}
	const limit = 100
	for i, item := range decided {
		if i == limit {
			fmt.Fprintf(out, "\nAnd %d more answers, in the run's artifact.\n", len(decided)-i)
			break
		}
		verdict := map[triage.Verdict]string{triage.Affected: "yes", triage.NotAffected: "no, not confirmed", triage.NotSure: "not sure"}[item.Verdict]
		advisory := item.Finding.Advisory
		fmt.Fprintf(out, "| %s | %s in %s | %s | %s |\n", item.Priority, report.Link(advisory.ID, advisory.URL), report.Code(item.Package), verdict, report.Escape(item.Reason))
	}
	if repository.Triage.Waiting > 0 {
		fmt.Fprintf(out, "\n%d more vulnerabilities have no answer yet, so their official rating counts.\n", repository.Triage.Waiting)
	}
	if len(decided)+repository.Triage.Waiting > 0 {
		out.WriteString("\n")
	}
}
