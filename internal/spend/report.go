package spend

import (
	"slices"
	"time"

	"github.com/yezz123/mendwire/skills"
)

// Report says what one command spent, and what came out of that.
type Report struct {
	// At is when the command started.
	At time.Time
	// USD is all of it. The jobs can add up to less.
	USD  float64
	Jobs []Job
	// Answers counts the new answers, and Repairs the updates and workarounds that
	// hold work of the agent, or got an answer of it to a review.
	Answers, Repairs int
	// LostRepairs counts the repairs that did not help, and LostUSD is their cost.
	LostRepairs int
	LostUSD     float64
}

// Free reports whether a command has spent nothing. A model without a price is not
// free.
func (r Report) Free() bool {
	return r.USD <= 0 && !slices.ContainsFunc(r.Jobs, func(job Job) bool { return job.Unknown })
}

// Bought returns what the answers and the repairs cost that are of use.
func (r Report) Bought() (answers, repairs float64) {
	for _, job := range r.Jobs {
		switch {
		case job.Kind == Eval, job.Kind == skills.Plan: // neither an answer nor a repair
		case !Reads(job.Kind):
			repairs += job.USD
		case !job.Failed:
			answers += job.USD
		}
	}
	return answers, max(0, repairs-r.LostUSD)
}

// Lost returns the jobs that brought nothing, and what they cost: questions that
// ended without an answer, plans that nobody could use, and repairs that did not
// help.
func (r Report) Lost() (jobs int, usd float64) {
	for _, job := range r.Jobs {
		if !job.Failed || !Reads(job.Kind) && job.Kind != skills.Plan {
			continue
		}
		usd += max(0, job.USD)
		if !job.Helpers {
			jobs++
		}
	}
	return jobs + r.LostRepairs, usd + r.LostUSD
}
