package publish

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/ci"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/marker"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/proposal"
	"github.com/yezz123/mendwire/internal/report"
	"github.com/yezz123/mendwire/internal/triage"
)

const (
	// maxText is a little below the longest text that GitHub accepts.
	maxText    = 65_000
	maxListed  = 30
	maxOutput  = 4000
	maxSummary = 500 // of an advisory
)

// Mendwire's own comments on a pull request begin in one of these ways, and so do
// those of earlier versions. With the token of a person, GitHub shows them as
// written by that person, and only this tells them apart.
const (
	checksPass   = "This project's own checks pass now."
	checksFail   = "This project's own checks fail on this pull request, and Mendwire's tests did not show it:"
	checksFailed = "This project's own checks failed on the last version of this pull request:"
)

// word matches the names, the versions and the IDs of all registries.
var word = regexp.MustCompile(`^[\w@/.:+~!-]*$`)

// checkWords refuses an update whose title or commit message would hold more than
// that. GitHub finds commands there: "[skip ci]" stops the project's checks, and
// "Closes #1" closes an issue.
func checkWords(item bundle.Fix) error {
	ids := advisoryIDs(slices.Concat(item.Plan.Findings, item.Outcome.Resolved))
	words := slices.Concat([]string{item.Plan.Name}, item.Plan.Wanted(), item.Outcome.Installed, ids)
	for _, text := range words {
		if !word.MatchString(text) || report.NamesIssue(text) {
			return fmt.Errorf("%q cannot be the name, the version or the vulnerability of an update", text)
		}
	}
	return nil
}

func title(item bundle.Fix) string {
	ids := advisoryIDs(item.Outcome.Resolved)
	what := fmt.Sprintf("%d vulnerabilities", len(ids))
	if len(ids) == 1 {
		what = ids[0]
	}
	text := fmt.Sprintf("[mendwire] Fix %s in %s: update to %s", what, item.Plan.Name, item.Outcome.Version(item.Plan))
	if item.Plan.Workaround {
		text = fmt.Sprintf("[mendwire] Temporary workaround for %s in %s", item.Plan.Findings[0].Advisory.ID, item.Plan.Name)
	}
	return report.Shorten(text, github.MaxTitle)
}

func commitMessage(item bundle.Fix) string {
	if item.Plan.Workaround {
		return fmt.Sprintf("Work around %s in %s\n\nThis is temporary. Remove it after the update of %s.\n", item.Plan.Findings[0].Advisory.ID, item.Plan.Name, item.Plan.Name)
	}
	var out strings.Builder
	fmt.Fprintf(&out, "Update %s to %s\n\nFixes:\n", item.Plan.Name, item.Outcome.Version(item.Plan))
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

// describe writes the text of a pull request, with its record. More comes after what
// it says about the update. In a very long one, the record goes without the effect on
// each file.
func describe(item bundle.Fix, answers []triage.Answer, more string, record *proposal.Record) (string, error) {
	visible := body(item, answers) + more
	text, err := marker.Append(visible, record)
	if err == nil && len(text) > maxText {
		record.Files = nil
		text, err = marker.Append(visible, record)
	}
	return text, err
}

// body explains the update to the person who reviews it. It leads with what
// they have to decide on. The answers may be nil.
func body(item bundle.Fix, answers []triage.Answer) string {
	if item.Plan.Workaround {
		return workaroundBody(item, answers)
	}
	var out strings.Builder
	plan := item.Plan
	fmt.Fprintf(&out, "Updates %s from %s to %s to fix %s.\n\n", report.Code(plan.Name), codes(plan.From()), report.Code(item.Outcome.Version(plan)),
		report.Count(len(advisoryIDs(item.Outcome.Resolved)), "known vulnerability"))

	out.WriteString(testSentence(item.Tests) + "\n")
	if plan.CrossesMajor(item.Outcome.Installed) {
		out.WriteString("\n**This is a new major version.** Check its release notes for breaking changes.\n")
	}
	if len(item.Outcome.Remaining) > 0 {
		fmt.Fprintf(&out, "\n**Not everything is fixed.** Still affected: %s.\n", codes(places(item.Outcome.Remaining)))
	} else if item.Outcome.Detail != "" {
		fmt.Fprintf(&out, "\n**Something failed after the update:** %s.\n", report.Code(item.Reason()))
	}
	if len(item.Outcome.Introduced) > 0 {
		fmt.Fprintf(&out, "\n**The update brings in other known vulnerabilities:** %s.\n", report.Some(links(item.Outcome.Introduced), maxListed))
	}

	writeResolved(&out, unique(item.Outcome.Resolved))
	writeAnswers(&out, item.Outcome.Resolved, answers)

	if agent := item.Agent; agent != nil && agent.Changed {
		fmt.Fprintf(&out, "\n### Changes made by the agent\n\nThe update alone was not enough, so %s edited the project. Review these changes with care.\n\n> %s\n",
			author(agent), report.Escape(agent.Summary))
	}
	writeFolded(&out, "Test output", item.Tests.Output)
	writeFolded(&out, "What went wrong", item.Outcome.Detail)
	writeFolded(&out, "Commands", strings.Join(item.Outcome.Commands, "\n"))
	out.WriteString("\nMendwire keeps this pull request up to date until someone else pushes to the branch. Close it to skip this version.\n")
	return out.String()
}

// author names the model that changed the code.
func author(agent *bundle.Agent) string {
	if agent.Model == "" {
		return "an AI model"
	}
	return "the AI model " + report.Code(agent.Model)
}

// writeResolved lists what an update fixes.
func writeResolved(out *strings.Builder, findings []model.Finding) {
	out.WriteString("\n| Vulnerability | Severity | Installed | Fixed in |\n| --- | --- | --- | --- |\n")
	for i, finding := range findings {
		if i == maxListed {
			fmt.Fprintf(out, "\nand %d more.\n", len(findings)-i)
			break
		}
		name := report.Link(finding.Advisory.ID, finding.Advisory.URL) + " " + summary(finding.Advisory)
		severity := finding.Advisory.Severity.String()
		if finding.Advisory.Briefing != "" {
			severity += " (" + report.Link("urgent", finding.Advisory.Briefing) + ")"
		}
		if finding.Advisory.Exploited != nil {
			severity += " (attackers use it)"
		}
		fmt.Fprintf(out, "| %s | %s | %s | %s |\n", name, severity, report.Code(finding.Component.Version), report.Code(finding.FixedVersion))
	}
}

func writeAnswers(out *strings.Builder, findings []model.Finding, answers []triage.Answer) {
	decided := triage.Decisions(findings, answers)
	if len(decided) == 0 {
		return
	}
	out.WriteString("\n### Does it affect this project?\n\nAn agent read the code, and Mendwire looked up its proofs. No person has confirmed this.\n\n")
	for i, answer := range decided {
		if i == maxListed {
			fmt.Fprintf(out, "- and %d more\n", len(decided)-i)
			break
		}
		fmt.Fprintf(out, "- %s: **%s**, priority %s. %s\n", report.Escape(answer.Vulnerability), answer.Verdict, answer.Priority, report.Escape(answer.Said()))
	}
}

// workaroundBody explains a temporary change. The scan still reports the
// vulnerability, so the text must not call it fixed.
func workaroundBody(item bundle.Fix, answers []triage.Answer) string {
	var out strings.Builder
	advisory, name := item.Plan.Findings[0].Advisory, report.Code(item.Plan.Name)
	fmt.Fprintf(&out, "**This is a temporary workaround, not a fix.** It is meant to protect the project from %s in %s until an update can be installed.\n\n%s\n",
		report.Link(advisory.ID, advisory.URL), name, summary(advisory))
	fmt.Fprintf(&out, "\nTests pass with this change. They cannot prove that it stops an attack, so check that part yourself. The tracking issue stays open until the real update is in. Then close this pull request, or remove the change if it is merged; a comment in the code marks it.\n")
	writeAnswers(&out, item.Plan.Findings, answers)
	if item.Agent != nil {
		fmt.Fprintf(&out, "\n### What the agent changed\n\nThis change was written by %s. Review it with care.\n\n> %s\n", author(item.Agent), report.Escape(item.Agent.Summary))
	}
	out.WriteString("\nClose this pull request if you do not want a workaround.\n")
	return out.String()
}

// failingText tells people that they have to look at a pull request.
func failingText(item bundle.Fix, repairs int, draft bool) string {
	var out strings.Builder
	fmt.Fprintf(&out, "%s\n\n%s\n", checksFail, checkList(item.Checks.Failed))
	switch {
	case item.Plan.Workaround:
	case item.Agent != nil && item.Agent.Attempts > 0:
		out.WriteString("An agent tried to repair it and found no change that helps. ")
	case repairs > 0:
		fmt.Fprintf(&out, "An agent has changed this pull request %s, and it still fails. ", report.Count(repairs, "time"))
	}
	out.WriteString("A person has to look at it. ")
	if draft {
		out.WriteString("Until the checks pass, this is a draft. ")
	}
	out.WriteString("If you push to the branch, Mendwire leaves it to you. If you close the pull request, Mendwire skips this version.\n")
	return out.String()
}

// repairedText explains a new version of a pull request.
func repairedText(item bundle.Fix) string {
	text := fmt.Sprintf("%s\n\n%s\n", checksFailed, checkList(item.Checks.Failed))
	text += "So an agent changed it. " + testSentence(item.Tests) + " The project's checks now run again.\n"
	if item.Agent != nil && item.Agent.Summary != "" {
		text += "\n> " + report.Escape(item.Agent.Summary) + "\n"
	}
	return text
}

func checkList(failed []ci.Check) string {
	var out strings.Builder
	for i, check := range failed {
		if i == maxListed {
			fmt.Fprintf(&out, "- and %d more\n", len(failed)-i)
			break
		}
		fmt.Fprintf(&out, "- %s\n", report.Link(check.Name, check.URL))
	}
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
		return "**Tests fail with this update** and pass without it."
	default:
		return "**No tests were run.** Mendwire has no test command for this repository."
	}
}

func summary(advisory model.Advisory) string {
	return report.Escape(report.Shorten(advisory.Summary, maxSummary))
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
	for _, finding := range findings {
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
	return report.Some(quoted, maxListed)
}

// writeFolded shows the end of a tool's output below a title that opens it.
func writeFolded(out *strings.Builder, title, text string) {
	if text = strings.TrimSpace(text[max(0, len(text)-maxOutput):]); text != "" {
		fmt.Fprintf(out, "\n<details><summary>%s</summary>\n\n%s\n\n</details>\n", title, report.Block("text", report.Message(text)))
	}
}
