package spend

import (
	"slices"
	"time"
)

// Report says what one command spent, and what came out of that.
type Report struct {
	// At is when the command started.
	At time.Time
	// USD is all of it. The jobs can add up to less.
	USD  float64
	Jobs []Job
	// Answers counts the new answers, and Repairs the updates and workarounds that
	// hold work of the agent.
	Answers, Repairs int
	// LostUSD is what repairs cost that did not help.
	LostUSD float64
}

// Lost is what jobs cost that brought nothing: questions that ended without an
// answer, and repairs that did not help.
func (r Report) Lost() float64 {
	return r.LostUSD + Sum(slices.DeleteFunc(slices.Clone(r.Jobs), func(job Job) bool { return !job.Failed || !Reads(job.Kind) }))
}
