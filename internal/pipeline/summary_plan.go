package pipeline

import (
	"fmt"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/plan"
	"github.com/yezz123/mendwire/internal/report"
)

// planText shows what the lead agent wanted, what came of it, and what it left out.
func planText(record *plan.Record) string {
	const limit = 100
	if record == nil {
		return ""
	}
	var out strings.Builder
	out.WriteString("\n### The plan of the run\n\n")
	if record.Why != "" {
		fmt.Fprintf(&out, "%s\n\n", report.EscapeLinks(record.Why))
	}
	if record.Note != "" {
		fmt.Fprintf(&out, "%s\n\n", report.EscapeLinks(record.Note))
	}
	for _, hint := range record.Hints {
		fmt.Fprintf(&out, "A person told the lead: %s\n\n", report.EscapeLinks(hint))
	}
	if made := planMade(record); made != "" {
		fmt.Fprintf(&out, "%s\n\n", made)
	}
	out.WriteString("| Repository | Job | Placed by | State | Cost | Result | Why |\n| --- | --- | --- | --- | ---: | --- | --- |\n")
	for _, step := range record.Steps[:min(len(record.Steps), limit)] {
		cost := fmt.Sprintf("$%.2f", step.CostUSD)
		if step.LimitUSD > 0 {
			cost += fmt.Sprintf(" of $%.2f", step.LimitUSD)
		}
		fmt.Fprintf(&out, "| %s | %s | %s | %s | %s | %s | %s |\n", report.Escape(step.Repository), jobName(step.Job),
			placedBy(step.By), step.State, cost, report.EscapeLinks(step.Result), report.EscapeLinks(step.Why))
	}
	if more := len(record.Steps) - limit; more > 0 {
		fmt.Fprintf(&out, "\nIn the run's artifact: %s.\n", report.Count(more, "more job"))
	}
	return out.String()
}

// planMade says who made the plan, and when.
func planMade(record *plan.Record) string {
	if record.Model == "" {
		return ""
	}
	text := fmt.Sprintf("Planned by %s for $%.2f", report.Code(record.Model), record.CostUSD)
	if !record.Began.IsZero() {
		text += ", in a run that was stopped, on " + record.Began.UTC().Format(time.DateOnly)
	}
	switch {
	case record.Changes == 1:
		text += ", and changed once"
	case record.Changes > 1:
		text += ", and changed " + report.Count(record.Changes, "time")
	}
	return text + "."
}

func placedBy(by plan.By) string {
	switch by {
	case plan.ByRule:
		return "a rule: attackers use it"
	case plan.ByLead:
		return "the lead"
	default:
		return "the usual order"
	}
}

// jobName describes a job for people.
func jobName(job plan.Job) string {
	switch job.Kind {
	case plan.Questions:
		return "vulnerabilities" + map[plan.Part]string{plan.Attacked: " that attackers use", plan.Serious: ", high or critical", plan.Rest: ", the rest"}[job.Part]
	case plan.Code:
		return "own code" + map[plan.Part]string{plan.Serious: ", high or critical", plan.Rest: ", the rest"}[job.Part]
	case plan.Access:
		return "missing access checks"
	case plan.Repairs:
		return "repairs of own code"
	default:
		return string(job.Kind)
	}
}
