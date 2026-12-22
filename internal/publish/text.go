package publish

import (
	"fmt"
	"strings"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/report"
)

const (
	maxListed = 30
	maxOutput = 4000
)

// record is what Mendwire remembers in a pull request.
type record struct {
	// Head is the last commit Mendwire made. A different head means that
	// someone else has worked on the branch.
	Head  string `json:"head"`
	To    string `json:"to"`
	Patch string `json:"patch"`
}

func title(item bundle.Fix) string {
	ids := advisoryIDs(item.Outcome.Resolved)
	what := fmt.Sprintf("%d vulnerabilities", len(ids))
	if len(ids) == 1 {
		what = ids[0]
	}
	return fmt.Sprintf("[mendwire] Fix %s in %s: update to %s", what, item.Plan.Name, item.Plan.To())
}

func commitMessage(item bundle.Fix) string {
	var out strings.Builder
	fmt.Fprintf(&out, "Update %s to %s\n\nFixes:\n", item.Plan.Name, item.Plan.To())
	for _, id := range advisoryIDs(item.Outcome.Resolved) {
		fmt.Fprintf(&out, "- %s\n", id)
	}
	return out.String()
}

func advisoryIDs(findings []model.Finding) []string {
	var ids []string
	seen := map[string]bool{}
	for _, finding := range findings {
		if id := finding.Advisory.ID; !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	return ids
}

// body explains the update to the person who reviews it. It leads with what
// they have to decide on.
func body(item bundle.Fix) string {
	var out strings.Builder
	plan := item.Plan
	fmt.Fprintf(&out, "Updates %s from %s to fix %s.\n\n", report.Code(plan.Name), codes(plan.From()),
		plural(len(advisoryIDs(item.Outcome.Resolved)), "known vulnerability", "known vulnerabilities"))

	out.WriteString(testSentence(item.Tests) + "\n")
	if plan.CrossesMajor() {
		out.WriteString("\n**This is a new major version.** Check its release notes for breaking changes.\n")
	}
	if len(item.Outcome.Remaining) > 0 {
		fmt.Fprintf(&out, "\n**Not everything is fixed.** Still affected: %s.\n", codes(places(item.Outcome.Remaining)))
	}
	if len(item.Outcome.Introduced) > 0 {
		fmt.Fprintf(&out, "\n**The update brings in other known vulnerabilities:** %s.\n", strings.Join(links(item.Outcome.Introduced), ", "))
	}

	out.WriteString("\n| Vulnerability | Severity | Installed | Fixed in |\n| --- | --- | --- | --- |\n")
	for i, finding := range unique(item.Outcome.Resolved) {
		if i == maxListed {
			fmt.Fprintf(&out, "\nand %d more.\n", len(unique(item.Outcome.Resolved))-i)
			break
		}
		name := report.Link(finding.Advisory.ID, finding.Advisory.URL) + " " + report.Escape(finding.Advisory.Summary)
		severity := finding.Advisory.Severity.String()
		if finding.Advisory.Briefing != "" {
			severity += " (" + report.Link("urgent", finding.Advisory.Briefing) + ")"
		}
		fmt.Fprintf(&out, "| %s | %s | %s | %s |\n", name, severity, report.Code(finding.Component.Version), report.Code(finding.FixedVersion))
	}

	if agent := item.Agent; agent != nil && agent.Error == "" {
		fmt.Fprintf(&out, "\n### Changes made by the agent\n\nThe update alone was not enough, so Claude Code edited the project. Review these changes with care.\n\n> %s\n",
			report.Escape(agent.Summary))
	}
	if item.Tests.After == bundle.TestsFailed && item.Tests.Output != "" {
		fmt.Fprintf(&out, "\n<details><summary>Test output</summary>\n\n%s\n\n</details>\n", codeBlock(item.Tests.Output))
	}
	if len(item.Outcome.Commands) > 0 {
		fmt.Fprintf(&out, "\n<details><summary>Commands</summary>\n\n%s\n\n</details>\n", codeBlock(strings.Join(item.Outcome.Commands, "\n")))
	}
	out.WriteString("\nMendwire keeps this pull request up to date until someone else pushes to the branch. Close it to skip this version.\n")
	return out.String()
}

func testSentence(tests bundle.Tests) string {
	switch {
	case tests.After == bundle.TestsPassed && tests.Before == bundle.TestsFailed:
		return "Tests pass with this update. They failed without it."
	case tests.After == bundle.TestsPassed:
		return "Tests pass with this update."
	case tests.After == bundle.TestsFailed && tests.Before == bundle.TestsFailed:
		return "**Tests fail, but they also fail without this update.** So they say nothing about it."
	case tests.After == bundle.TestsFailed:
		return "**Tests fail with this update** and pass without it, so this is a draft."
	default:
		return "**No tests were run.** Mendwire has no test command for this repository."
	}
}

func unique(findings []model.Finding) []model.Finding {
	var kept []model.Finding
	seen := map[string]bool{}
	for _, finding := range findings {
		if key := finding.Advisory.ID + finding.Component.Version; !seen[key] {
			seen[key] = true
			kept = append(kept, finding)
		}
	}
	return kept
}

func links(findings []model.Finding) []string {
	var out []string
	for i, finding := range findings {
		if i == maxListed {
			return append(out, "and more")
		}
		out = append(out, report.Link(finding.Advisory.ID, finding.Advisory.URL)+" in "+report.Code(finding.Component.String()))
	}
	return out
}

func places(findings []model.Finding) []string {
	var out []string
	seen := map[string]bool{}
	for _, finding := range findings {
		if place := finding.Component.String() + " in " + finding.Component.Path; !seen[place] {
			seen[place] = true
			out = append(out, place)
		}
	}
	return out
}

func codes(values []string) string {
	quoted := make([]string, len(values))
	for i, value := range values {
		quoted[i] = report.Code(value)
	}
	return strings.Join(quoted, ", ")
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// codeBlock shows tool output literally, with a fence longer than any inside.
func codeBlock(text string) string {
	text = text[max(0, len(text)-maxOutput):]
	fence := "```"
	for strings.Contains(text, fence) {
		fence += "`"
	}
	return fence + "text\n" + strings.ToValidUTF8(strings.TrimSpace(text), "") + "\n" + fence
}
