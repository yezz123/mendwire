package pipeline

import (
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/fix"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/report"
	"github.com/yezz123/mendwire/internal/triage"
)

// Summary writes an overview of a run in Markdown. The notes are for people, and
// are in Markdown too.
func Summary(w io.Writer, cfg config.Config, results bundle.Bundle, notes ...string) error {
	var out strings.Builder
	fmt.Fprintf(&out, "## Mendwire run\n\nRepositories checked: %d. Time: %s. Mode: %s.\n\n",
		len(results.Repositories), results.FinishedAt.Sub(results.StartedAt).Round(time.Second), cfg.Mode)
	out.WriteString("| Repository | Critical | High | Medium | Low | Unknown | Needs action | New updates |\n| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
	for _, repository := range results.Repositories {
		if repository.Error != "" && len(repository.Scan.Findings) == 0 {
			fmt.Fprintf(&out, "| %s | could not be checked | | | | | | |\n", report.Escape(repository.Name))
			continue
		}
		counts := repository.Scan.Severities()
		ready := 0
		for _, item := range repository.Fixes {
			if item.Patch != "" {
				ready++
			}
		}
		fmt.Fprintf(&out, "| %s | %d | %d | %d | %d | %d | %d | %d |\n", report.Escape(repository.Name),
			counts[model.SeverityCritical], counts[model.SeverityHigh], counts[model.SeverityMedium], counts[model.SeverityLow], counts[model.SeverityUnknown],
			Urgent(cfg, repository), ready)
	}
	out.WriteString(costOf(results))
	for _, note := range notes {
		out.WriteString("\n" + note + "\n")
	}
	out.WriteString(deployments(cfg.Regions))
	out.WriteString(planText(results.Plan))
	out.WriteString(heldText(results.Held))
	for _, repository := range results.Repositories {
		out.WriteString(details(cfg, repository))
	}
	_, err := io.WriteString(w, out.String())
	return err
}

// costOf says what the agent cost. A model without a price is not free.
func costOf(results bundle.Bundle) string {
	var unpriced []string
	for _, job := range results.Jobs {
		if job.Unknown {
			unpriced = append(unpriced, report.Code(job.Model))
		}
	}
	slices.Sort(unpriced)
	unpriced = slices.Compact(unpriced)
	cost := results.CostUSD()
	switch {
	case len(unpriced) > 0:
		return fmt.Sprintf("\nThe agent cost $%.2f, and nobody knows how much for %s: the configuration has no price for it.\n", cost, report.Some(unpriced, 5))
	case cost > 0:
		return fmt.Sprintf("\nThe agent cost $%.2f.\n", cost)
	}
	return ""
}

// deployments says how old the lists of deployments are. They have no end date,
// so only a person can tell when one is out of date.
func deployments(regions []config.Region) string {
	var days []string
	for _, region := range regions {
		if made := region.Deployed.Made; made != "" {
			days = append(days, made+" for "+report.Escape(region.Name))
		}
	}
	if len(days) == 0 {
		return ""
	}
	return "\nThe lists of deployments were made on: " + strings.Join(days, ", ") + ".\n"
}

// details explains one repository. It is empty when there is nothing to say.
func details(cfg config.Config, repository bundle.Repository) string {
	parts := []string{
		problemList(repository),
		weaknessTable(repository),
		repository.Judged.Table(repository.Name, repository.Commit, repository.Weaknesses.Found, maxJudged),
		left("The agent has not looked at", repository.Judged.Waiting, "place"),
		accessText(repository),
		workflowList(repository),
		secretList(repository),
		codeList(repository),
		triageTable(repository),
		left("No answer yet, so the official rating counts", repository.Triage.Waiting, "vulnerability"),
		updateTable(repository.Fixes),
		left("Left for a later run", repository.Postponed, "update"),
		findingList(withoutUpdate(urgent(cfg, repository, cfg.IgnoreUnfixed), repository.Fixes)),
	}
	parts = slices.DeleteFunc(parts, func(part string) bool { return part == "" })
	if len(parts) == 0 {
		return ""
	}
	// A table right after a list would be a part of it.
	return fmt.Sprintf("\n### %s\n\n%s", report.Escape(repository.Name), strings.Join(parts, "\n"))
}

// left counts what the run did not get to.
func left(what string, count int, noun string) string {
	if count == 0 {
		return ""
	}
	return what + ": " + report.Count(count, "more "+noun) + ".\n"
}

// problemList says what went wrong, and what could not be added to the findings.
func problemList(repository bundle.Repository) string {
	problems := slices.Concat(repository.Scan.Problems, repository.Weaknesses.Problems)
	if reason := repository.Error; reason != "" {
		// After an incomplete scan, the error names the problems of the scan itself.
		problems = slices.DeleteFunc(problems, func(problem string) bool { return strings.Contains(reason, problem) })
		problems = slices.Insert(problems, 0, reason)
	}
	var out strings.Builder
	for _, problem := range problems {
		fmt.Fprintf(&out, "- **Problem:** %s\n", report.Escape(problem))
	}
	for _, gap := range repository.Scan.Gaps {
		fmt.Fprintf(&out, "- **Not added:** %s\n", report.Escape(gap))
	}
	for _, notice := range repository.Weaknesses.Notices {
		fmt.Fprintf(&out, "- **Note:** %s. %s\n", report.Escape(notice.Title), report.Escape(notice.Detail))
	}
	said, notes := slices.Concat(repository.Triage.Problems, repository.Judged.Problems), slices.Concat(repository.Triage.Notes, repository.Judged.Notes)
	if repository.Access != nil {
		said, notes = append(said, repository.Access.Problems...), append(notes, repository.Access.Notes...)
	}
	for _, problem := range said {
		fmt.Fprintf(&out, "- **Triage:** %s\n", report.Escape(problem))
	}
	for _, note := range notes {
		fmt.Fprintf(&out, "- **Note:** %s\n", report.Escape(note))
	}
	return out.String()
}

// maxJudged is how much room the answers about one project's code get, in
// characters.
const maxJudged = 40_000

// accessText says what the agents found out about the places where data from outside
// comes in.
func accessText(repository bundle.Repository) string {
	if repository.Access == nil {
		return ""
	}
	parts := []string{
		repository.Access.Table(repository.Name, repository.Commit, maxJudged),
		repository.Access.Rest(repository.Name, repository.Commit, 50),
	}
	parts = slices.DeleteFunc(parts, func(part string) bool { return part == "" })
	if len(parts) == 0 {
		parts = append(parts, "The agents found no place where data from outside comes in.\n")
	}
	return "Missing access checks:\n\n" + strings.Join(parts, "\n")
}

func weaknessTable(repository bundle.Repository) string {
	found := repository.Weaknesses.Found
	if len(found) == 0 {
		return ""
	}
	return "In the project's own files:\n\n" + report.Weaknesses(repository.Name, repository.Commit, found)
}

// workflowList says which workflows can be repaired, and which problems in them a
// person has to solve.
func workflowList(repository bundle.Repository) string {
	const limit = 50
	var out strings.Builder
	if changes := repository.Workflows.Changes; len(changes) > 0 {
		out.WriteString("Ready for a draft pull request:\n\n")
		for i, change := range changes {
			if i == limit {
				fmt.Fprintf(&out, "- and %s\n", report.Count(len(changes)-i, "more workflow"))
				break
			}
			fmt.Fprintf(&out, "- %s: %s\n", report.Link(change.File, report.FileURL(repository.Name, repository.Commit, change.File, 0)), report.Count(len(change.Problems), "unsafe setting"))
		}
	}
	if left := repository.Workflows.Left; len(left) > 0 {
		if out.Len() > 0 {
			out.WriteString("\n")
		}
		out.WriteString("A person has to repair these:\n\n")
		for i, item := range left {
			if i == limit {
				fmt.Fprintf(&out, "- and %s\n", report.Count(len(left)-i, "more unsafe setting"))
				break
			}
			fmt.Fprintf(&out, "- %s, %s: %s\n", report.Link(fmt.Sprintf("%s:%d", item.File, item.Line), report.FileURL(repository.Name, repository.Commit, item.File, item.Line)),
				report.Escape(item.Rule), report.Escape(item.Reason))
		}
	}
	return out.String()
}

// secretList says which revoked secrets the code can read from the environment, and
// which ones a person has to take out of it.
func secretList(repository bundle.Repository) string {
	const limit = 50
	var out strings.Builder
	if changes := repository.Secrets.Changes; len(changes) > 0 {
		out.WriteString("The code can read these revoked secrets from the environment:\n\n")
		for _, change := range changes[:min(len(changes), limit)] {
			fmt.Fprintf(&out, "- %s: %s\n", report.Link(change.File, report.FileURL(repository.Name, repository.Commit, change.File, change.Places[0].Line)), report.Count(len(change.Places), "place"))
		}
		if more := len(changes) - limit; more > 0 {
			fmt.Fprintf(&out, "- and %s\n", report.Count(more, "more file"))
		}
	}
	if left := repository.Secrets.Left; len(left) > 0 {
		if out.Len() > 0 {
			out.WriteString("\n")
		}
		out.WriteString("A person has to take these revoked secrets out of the code:\n\n")
		for _, item := range left[:min(len(left), limit)] {
			fmt.Fprintf(&out, "- %s: %s\n", report.Link(fmt.Sprintf("%s:%d", item.File, item.Line), report.FileURL(repository.Name, item.Commit, item.File, item.Line)), report.Escape(item.Reason))
		}
		if more := len(left) - limit; more > 0 {
			fmt.Fprintf(&out, "- and %s\n", report.Count(more, "more secret"))
		}
	}
	return out.String()
}

// codeList says which mistakes in the code the agent has repaired, and why the
// others have no repair.
func codeList(repository bundle.Repository) string {
	const limit = 50
	if len(repository.CodeRepairs) == 0 {
		return ""
	}
	var out strings.Builder
	out.WriteString("Repairs of real mistakes in the code:\n\n")
	for _, repair := range repository.CodeRepairs[:min(len(repository.CodeRepairs), limit)] {
		says := "ready. A new test fails without it, all tests pass with it, and Opengrep no longer finds the mistake"
		if repair.Patch == "" {
			says = report.Escape(report.Shorten(repair.Skipped, 300))
		}
		fmt.Fprintf(&out, "- %s in %s: %s", report.Code(repair.Rule), report.Link(fmt.Sprintf("%s:%d", repair.File, repair.Lines[0]), report.FileURL(repository.Name, repository.Commit, repair.File, repair.Lines[0])), strings.TrimSuffix(says, "."))
		if repair.Agent != nil {
			fmt.Fprintf(&out, " (the agent ran %s for $%.2f)", report.Count(repair.Agent.Attempts, "time"), repair.Agent.CostUSD)
		}
		out.WriteString("\n")
	}
	if more := len(repository.CodeRepairs) - limit; more > 0 {
		fmt.Fprintf(&out, "- and %s\n", report.Count(more, "more mistake"))
	}
	return out.String()
}

// triageTable lists the agent's answers, the most urgent first.
func triageTable(repository bundle.Repository) string {
	const limit = 100
	decided := triage.Decisions(repository.Scan.Findings, repository.Triage.Answers)
	if len(decided) == 0 {
		return ""
	}
	var out strings.Builder
	out.WriteString("| Priority | Vulnerability | Affects the project | Why |\n| --- | --- | --- | --- |\n")
	verdicts := map[triage.Verdict]string{triage.Affected: "yes", triage.NotAffected: "no, not confirmed", triage.NotSure: "not sure"}
	for _, item := range decided[:min(len(decided), limit)] {
		advisory := item.Finding.Advisory
		fmt.Fprintf(&out, "| %s | %s in %s | %s | %s |\n", item.Priority,
			report.Link(advisory.ID, advisory.URL), report.Code(item.Package), verdicts[item.Verdict], report.Escape(item.Said()))
	}
	if more := len(decided) - limit; more > 0 {
		fmt.Fprintf(&out, "\nIn the run's artifact: %s.\n", report.Count(more, "more answer"))
	}
	return out.String()
}

func updateTable(fixes []bundle.Fix) string {
	if len(fixes) == 0 {
		return ""
	}
	var out strings.Builder
	out.WriteString("| Update | To | Result | Tests |\n| --- | --- | --- | --- |\n")
	for _, item := range fixes {
		out.WriteString(updateRow(item))
	}
	return out.String()
}

func updateRow(item bundle.Fix) string {
	to := item.Outcome.Version(item.Plan)
	switch {
	case item.Plan.Workaround:
		to = "workaround for " + item.Plan.Findings[0].Advisory.ID
	case item.Outcome.Status == fix.StatusFailed:
		to = strings.Join(item.Plan.Wanted(), ", ") // the old version is still installed
	}
	tests := " " + testResult(item.Tests)
	if item.Skipped != "" { // nothing was tested
		tests = ""
	}
	return fmt.Sprintf("| %s | %s | %s |%s |\n", report.Code(item.Plan.Name), report.Code(to), updateResult(item), tests)
}

// updateResult says how an update ended, and why it or the agent did not get
// further.
func updateResult(item bundle.Fix) string {
	result, record := string(item.Outcome.Status), item.Agent
	if item.Patch != "" && record != nil && record.Changed && !item.Plan.Workaround {
		result += ", with changes by the agent"
	}
	switch {
	case item.Skipped != "":
		result = report.Escape(item.Skipped)
	case item.Patch == "" || item.Outcome.Detail != "": // an update can work and still leave something to do
		result += ": " + report.Escape(item.Reason())
	}
	if record != nil && record.Error != "" {
		problem, _, _ := strings.Cut(record.Error, "\n")
		result += ". The agent's last attempt failed: " + report.Escape(problem)
	}
	return result
}

func testResult(tests bundle.Tests) string {
	if tests.After == bundle.TestsFailed && tests.Before == bundle.TestsFailed {
		return "failed, also without the update"
	}
	return string(tests.After)
}

// withoutUpdate leaves out the findings that an update in the table is for.
func withoutUpdate(findings []model.Finding, fixes []bundle.Fix) []model.Finding {
	type place struct {
		component model.Component
		advisory  string
	}
	key := func(finding model.Finding) place { return place{finding.Component, finding.Advisory.ID} }
	covered := map[place]bool{}
	for _, item := range fixes {
		for _, finding := range item.Plan.Findings {
			covered[key(finding)] = true
		}
	}
	return slices.DeleteFunc(findings, func(finding model.Finding) bool { return covered[key(finding)] })
}

// findingList names each finding once, whatever the number of files it is in,
// but names every file that only a person can change.
func findingList(findings []model.Finding) string {
	if len(findings) == 0 {
		return ""
	}
	const limit = 15
	var lines []string
	for _, finding := range findings {
		advisory := finding.Advisory
		line := fmt.Sprintf("- %s %s in %s", advisory.Severity, report.Link(advisory.ID, advisory.URL), report.Code(finding.Component.String()))
		if finding.FixedVersion != "" {
			line += ", fixed in " + report.Code(finding.FixedVersion)
		}
		if advisory.Briefing != "" {
			line += " (" + report.Link("urgent", advisory.Briefing) + ")"
		}
		if finding.FixedVersion != "" && inProtectedFile(finding) {
			line += "; a person has to change " + report.Code(finding.Component.Path)
		}
		line += "\n"
		if slices.Contains(lines, line) {
			continue
		}
		if len(lines) == limit {
			lines = append(lines, "- and more, listed in the run's artifact\n")
			break
		}
		lines = append(lines, line)
	}
	return "Needs action, without an update in this run:\n\n" + strings.Join(lines, "")
}
