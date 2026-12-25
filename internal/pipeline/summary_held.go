package pipeline

import (
	"fmt"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/report"
	"github.com/yezz123/mendwire/internal/steer"
)

// heldText lists the jobs that waited for a yes in vain, and those that a person
// stopped.
func heldText(held []steer.Held) string {
	const limit = 100
	if len(held) == 0 {
		return ""
	}
	var out strings.Builder
	out.WriteString("\n### Jobs that did not run to their end\n\n| Job | About | At most | What happened |\n| --- | --- | ---: | --- |\n")
	for _, job := range held[:min(len(held), limit)] {
		about := strings.TrimPrefix(job.Repository+": "+job.Subject, ": ")
		fmt.Fprintf(&out, "| %s | %s | $%.2f | %s |\n", job.Kind, report.Escape(strings.TrimSuffix(about, ": ")), job.MostUSD, whatHappened(job))
	}
	if more := len(held) - limit; more > 0 {
		fmt.Fprintf(&out, "\nIn the run's artifact: %s.\n", report.Count(more, "more job"))
	}
	unasked := func(job steer.Held) bool { return job.Why == steer.NeedsYes || job.Why == steer.NoAnswer }
	if i := slices.IndexFunc(held, unasked); i >= 0 {
		fmt.Fprintf(&out, "\nTo allow a job, start the run with its name: %s. The name of a kind, such as %s, allows all of them, and %s allows everything.\n",
			report.Code("--approve "+held[i].Approval()), report.Code("--approve "+string(held[i].Kind)), report.Code("--approve "+steer.Everything))
	}
	return out.String()
}

func whatHappened(job steer.Held) string {
	switch job.Why {
	case steer.NeedsYes:
		return "It needs a yes, and nobody was there to ask."
	case steer.NoAnswer:
		return "It needs a yes, and nobody answered in time."
	case steer.SaidNo:
		return "A person said no."
	default:
		return fmt.Sprintf("A person stopped it. It cost $%.2f.", job.CostUSD)
	}
}
