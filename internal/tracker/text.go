package tracker

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/marker"
	"github.com/yezz123/mendwire/internal/report"
)

func issueTitle(state record) string {
	name := ""
	if len(state.Places) > 0 {
		name = " in " + nameOf(state.Places[0].Component)
	}
	return fmt.Sprintf("%s%s (%s)", state.ID, name, state.urgent().Priority)
}

// maxIssue is a little below the longest text that GitHub accepts.
const maxIssue = 65_000

// render writes the text of an issue. When it gets too long, it leaves out the
// text of the workarounds, which are also in the run's artifact.
func render(state record) (string, error) {
	text, err := write(state)
	if err != nil || len(text) <= maxIssue {
		return text, err
	}
	state.Places = slices.Clone(state.Places)
	for i := range state.Places {
		state.Places[i].Change = ""
	}
	return write(state)
}

// write puts everything into one text, with the record at the end.
func write(state record) (string, error) {
	var out strings.Builder
	fmt.Fprintf(&out, "%s\n\n", report.Escape(state.Summary))
	most := state.urgent()
	fmt.Fprintf(&out, "**Priority: %s**, because %s.", most.Priority, report.Escape(most.Why))
	if most.Priority != state.Severity {
		fmt.Fprintf(&out, " Official rating: %s.", state.Severity)
	}
	fmt.Fprintf(&out, " Details: %s.\n", report.Link(state.ID, state.URL))
	if state.Exploited != "" {
		fmt.Fprintf(&out, "\n**Urgent:** attackers use it. CISA listed it on %s.\n", report.Escape(state.Exploited))
	}
	if state.Briefing != "" {
		fmt.Fprintf(&out, "\n**Urgent:** %s covers this threat.\n", report.Link("Zero Wire", state.Briefing))
	}
	out.WriteString("\n| Project | Component | Where | Fixed in | Due | Status |\n| --- | --- | --- | --- | --- | --- |\n")
	for _, p := range state.Places {
		out.WriteString(p.row())
	}
	for _, found := range state.Answers {
		if slices.ContainsFunc(state.Places, func(p place) bool { return p.open() && p.Repository == found.Repository }) {
			out.WriteString("\n" + describe(found))
		}
	}
	shown := map[string]bool{}
	for _, p := range state.Places {
		if p.open() && p.Change != "" && !shown[p.Repository] {
			shown[p.Repository] = true
			fmt.Fprintf(&out, "\n<details><summary>Temporary workaround for %s</summary>\n\n%s is public, so this has no pull request, which would show the weak spot. "+
				"The tests pass with this change. Save it as a file and use <code>git apply</code>.\n\n%s\n\n</details>\n",
				report.Escape(p.Repository), report.Escape(p.Repository), report.Block("diff", p.Change))
		}
	}
	out.WriteString("\nMendwire updates this issue and closes it when no project is affected.")
	if len(state.Answers) > 0 {
		fmt.Fprintf(&out, " If you know more, write a comment, for example with logs, and add the label `%s`. The agent then looks again.", TriageLabel)
	}
	out.WriteString("\n")
	return marker.Append(out.String(), state)
}

// row is one line of the table in an issue.
func (p place) row() string {
	fixed, due := "none yet", ""
	if p.Fixed != "" {
		fixed = report.Code(p.Fixed)
	}
	if p.open() && !p.Due.IsZero() {
		due = p.Due.Format(time.DateOnly)
	}
	return fmt.Sprintf("| %s | %s | %s | %s | %s | %s |\n", report.Escape(p.Repository), report.Code(p.Component), report.Escape(p.Path), fixed, due, p.status())
}

// status says what happened in this place, or what comes next.
func (p place) status() string {
	switch {
	case p.Accepted != "":
		return "accepted on " + p.ResolvedAt.Format(time.DateOnly) + ": " + report.Escape(p.Accepted)
	case !p.open():
		return "resolved on " + p.ResolvedAt.Format(time.DateOnly)
	}

	status := "open since " + p.FirstSeen.Format(time.DateOnly)
	switch {
	case p.PullRequest != "" && p.ChecksFail:
		status = report.Link("review the pull request", p.PullRequest) + ", which fails the project's own checks"
	case p.PullRequest != "":
		status = report.Link("review the pull request", p.PullRequest)
	case p.Fixed == "":
		status = "waiting for a fix"
	}
	switch {
	case p.Workaround != "":
		status += ", " + report.Link("temporary workaround", p.Workaround)
	case p.Change != "":
		status += ", temporary workaround below"
	}
	return status
}
