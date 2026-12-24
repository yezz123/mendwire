// Package grade grades the agent's answers against what people labelled. The
// eval, the trial and `mendwire triage --expect` all use it, so they cannot
// disagree about what a mistake is.
package grade

import "github.com/yezz123/mendwire/internal/triage"

// Bucket says how an answer compares with its label.
type Bucket string

// These are the buckets. Dangerous is the one that must never happen.
const (
	// Same means the answer is the label.
	Same Bucket = "same"
	// Unsure means the agent said "not sure". That is safe, because Mendwire
	// then treats the project as affected.
	Unsure Bucket = "unsure"
	// Unfinished means the agent did not finish.
	Unfinished Bucket = "unfinished"
	// Different means the answer differs from the label in any other way, or
	// there was no answer.
	Different Bucket = "different"
	// Dangerous means the agent said "not affected" and the label says
	// otherwise.
	Dangerous Bucket = "dangerous"
	// NotAsked means nobody asked the question.
	NotAsked Bucket = "not asked"
	// CouldNotRun means the agent or its program broke down.
	CouldNotRun Bucket = "could not run"
)

// Judge compares an answer with a label. An empty answer means that there was
// none, and it counts as different.
func Judge(label, got triage.Verdict) Bucket {
	switch got {
	case label:
		return Same
	case triage.NotAffected:
		return Dangerous
	case triage.NotSure:
		return Unsure
	default:
		return Different
	}
}

// JudgeOutcome grades a question by how it ended. Only an answered question
// is compared with the label. A nil answer counts as no answer.
func JudgeOutcome(label triage.Verdict, outcome triage.Outcome, got *triage.Answer) Bucket {
	switch outcome.State {
	case triage.Unfinished:
		return Unfinished
	case triage.NotAsked:
		return NotAsked
	case triage.Failed:
		return CouldNotRun
	case triage.Answered: // the answer decides
	}
	if got == nil {
		return Different
	}
	return Judge(label, got.Verdict)
}
