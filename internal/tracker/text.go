package tracker

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/marker"
	"github.com/yezz123/mendwire/internal/report"
)

func issueTitle(state record) string {
	name := ""
	if len(state.Places) > 0 {
		name = " in " + nameOf(state.Places[0].Component)
	}
	return report.Shorten(fmt.Sprintf("%s%s (%s)", state.ID, name, state.urgent().Priority), github.MaxTitle)
}

const (
	// maxIssue is a little below the longest text that GitHub accepts.
	maxIssue = 65_000
	// maxList is for the longest list in it, and leaves room for the rest.
	maxList = 40_000
	// maxSummary is for what a source says about a vulnerability.
	maxSummary = 500
)

// textAfter writes the text of an issue, with the run when that changes it. A run
// without any news changes nothing, or it would have to write every issue.
func textAfter(state record, issue *github.Issue, done *progress) (string, error) {
	text, err := render(state)
	if err != nil || issue != nil && unchanged(*issue, text) {
		return text, err
	}
	state.Places = slices.Clone(state.Places)
	for i := range state.Places {
		if p := &state.Places[i]; done.checked[p.Repository] {
			p.Run = done.started
		}
	}
	return render(state)
}

// render writes the text of an issue. Each step leaves out more, until GitHub
// accepts the length.
func render(state record) (string, error) {
	state.Places, state.Answers = slices.Clone(state.Places), slices.Clone(state.Answers)
	state.Corrected, state.corrections = slices.Clone(state.Corrected), slices.Clone(state.corrections)
	for _, leaveOut := range []func(*record){
		func(*record) {}, // nothing at first
		(*record).dropChanges,
		(*record).dropExposures,
		(*record).dropReasons,
		(*record).dropRuns,
		(*record).dropPast,
	} {
		leaveOut(&state)
		if text, err := write(state); err != nil || len(text) <= maxIssue {
			return text, err
		}
	}
	return "", fmt.Errorf("an issue has no room for %s", report.Count(len(state.Places), "place"))
}

// dropChanges leaves out the workarounds, which are also in the results of the
// run.
func (r *record) dropChanges() {
	for i := range r.Places {
		r.Places[i].Change = ""
	}
}

// dropExposures leaves out what the answers say about regions, which changes no
// priority. The results of the run have it too.
func (r *record) dropExposures() {
	for i := range r.Answers {
		r.Answers[i].Exposure = nil
	}
}

// dropReasons leaves only the verdicts of the agent and of people, and what they are
// about.
func (r *record) dropReasons() {
	for i := range r.Answers {
		r.Answers[i].Reason, r.Answers[i].Proof, r.Answers[i].Second = "", nil, nil
	}
	for i := range r.Corrected {
		r.Corrected[i].Reason = ""
	}
	for i := range r.corrections {
		r.corrections[i].Reason = ""
	}
}

// dropPast leaves out what nobody has to do any more. One place always stays,
// because the title and the priority need it.
func (r *record) dropPast() {
	most := r.urgent()
	r.Places = slices.DeleteFunc(r.Places, func(p place) bool { return !p.open() })
	if len(r.Places) == 0 {
		r.Places = []place{most}
	}
	r.Answers = slices.DeleteFunc(r.Answers, func(a answer) bool { return !r.counts(a) })
}

// dropRuns leaves out what the next runs only need to know late results by. The
// day when a place was resolved also tells some of them.
func (r *record) dropRuns() {
	for i := range r.Places {
		r.Places[i].Run = time.Time{}
	}
}

// fit joins the first texts that stay below a size, and counts the others.
func fit(texts []string, size int) (joined string, left int) {
	count := 0
	for count < len(texts) && len(texts[count]) <= size {
		size -= len(texts[count])
		count++
	}
	return strings.Join(texts[:count], ""), len(texts) - count
}

// maxNames is how many projects one line names.
const maxNames = 10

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
		if state.counts(found) {
			out.WriteString("\n" + describe(found, state.overrules(&found)))
		}
	}
	out.WriteString(state.correctionsText())
	shown := map[[2]string]bool{}
	for _, p := range state.Places {
		if key := [2]string{p.Repository, p.Change}; p.open() && p.Change != "" && !shown[key] {
			shown[key] = true
			fmt.Fprintf(&out, "\n<details><summary>Temporary workaround for %s</summary>\n\n%s is public, so this has no pull request, which would show the weak spot. "+
				"The tests pass with this change. Save it as a file and use <code>git apply</code>.\n\n%s\n\n</details>\n",
				report.Escape(p.Repository), report.Escape(p.Repository), report.Block("diff", p.Change))
		}
	}
	out.WriteString("\nMendwire updates this issue and closes it when no project is affected.")
	if len(state.Answers) > 0 {
		fmt.Fprintf(&out, " If you know more, write a comment, for example with logs, and add the label `%s`. The agent then looks again. "+
			"Is an answer wrong? Begin the comment with `%s affected` or `%s not affected`, and say why below. The next answers [take that into account](%s).",
			TriageLabel, correctCommand, correctCommand, correctionPage)
	}
	out.WriteString("\n")
	return marker.Append(out.String(), state)
}

// row is one line of the table in an issue.
func (p *place) row() string {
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
func (p *place) status() string {
	switch {
	case p.Accepted != "":
		return "accepted on " + p.ResolvedAt.Format(time.DateOnly) + ": " + report.Escape(p.Accepted)
	case !p.open():
		return "resolved on " + p.ResolvedAt.Format(time.DateOnly)
	}

	status := "open since " + p.FirstSeen.Format(time.DateOnly)
	switch {
	case p.PullRequest != "" && p.ChecksFail:
		status = report.Link("review the pull request", p.PullRequest) + ", which failed the project's own checks"
	case p.PullRequest != "":
		status = report.Link("review the pull request", p.PullRequest)
	case p.Fixed == "":
		status = "waiting for a fix"
	case p.byHand():
		status = "a person has to change this file"
	}
	switch {
	case p.Workaround != "":
		status += ", " + report.Link("temporary workaround", p.Workaround)
	case p.Change != "":
		status += ", temporary workaround below"
	}
	return status
}
