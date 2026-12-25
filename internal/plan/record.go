package plan

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"time"
	"unicode/utf8"
)

// By says who put a job in its place.
type By string

// These can decide about a job.
const (
	ByRule  By = "rule"  // a rule of Mendwire, for what attackers already use
	ByLead  By = "lead"  // the lead agent
	ByUsual By = "usual" // nobody, so it has the place that it has without a plan
)

// State is what became of a job.
type State string

// These are the ways that a job can end.
const (
	Finished State = "done"
	LeftOut  State = "left out" // because the lead wanted that
	Stopped  State = "stopped"  // the run ended before the job did
	Failed   State = "failed"   // Result says why
)

// Step is one job of a plan, and what became of it.
type Step struct {
	Job
	By    By     `json:"by"`
	State State  `json:"state"`
	Why   string `json:"why,omitempty"` // in the words of the lead
	// LimitUSD is the most that the model could cost.
	LimitUSD float64 `json:"limit_usd,omitempty"`
	CostUSD  float64 `json:"cost_usd,omitempty"`
	Result   string  `json:"result,omitempty"`
}

// Record is the plan of a run, and what the run made of it.
type Record struct {
	Model   string  `json:"model,omitempty"`
	CostUSD float64 `json:"cost_usd,omitempty"` // of the lead itself
	Why     string  `json:"why,omitempty"`
	// Note says what the plan does not cover, or why there is none. The usual order
	// counts there.
	Note string `json:"note,omitempty"`
	// Hints is what the person who watched the run wrote to the lead.
	Hints []string `json:"hints,omitempty"`
	// Changes is how often the lead changed the plan.
	Changes int `json:"changes,omitempty"`
	// Began is set when the plan comes from an earlier run that was stopped.
	Began time.Time `json:"began,omitzero"`
	Steps []Step    `json:"steps,omitempty"`
}

// Check looks at the form of a record, which can come from outside.
func (r *Record) Check() error {
	if r == nil {
		return nil
	}
	if len(r.Steps) > MaxSteps {
		return fmt.Errorf("the plan has %d steps", len(r.Steps))
	}
	texts, amounts := append([]string{r.Model, r.Why, r.Note}, r.Hints...), []float64{r.CostUSD}
	for _, step := range r.Steps {
		if err := step.check(); err != nil {
			return err
		}
		if !slices.Contains([]By{ByRule, ByLead, ByUsual}, step.By) || !slices.Contains([]State{Finished, LeftOut, Stopped, Failed}, step.State) {
			return fmt.Errorf("the plan has a step with the unknown state %q or %q", step.By, step.State)
		}
		texts, amounts = append(texts, step.Why, step.Result), append(amounts, step.LimitUSD, step.CostUSD)
	}
	if slices.ContainsFunc(texts, func(text string) bool { return utf8.RuneCountInString(text) > maxText }) {
		return errors.New("the plan has a text that is too long")
	}
	if slices.ContainsFunc(amounts, func(dollars float64) bool { return !(dollars >= 0) || math.IsInf(dollars, 0) }) { // also what is not a number
		return errors.New("the plan has a cost that is no amount of money")
	}
	return nil
}
