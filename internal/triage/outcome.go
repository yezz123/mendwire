package triage

import "errors"

// ErrBroken says that the agent's program broke down. Together with
// ErrUnfinished it means that asking again may not help.
var ErrBroken = errors.New("the agent's program broke down")

// State is how a question ended.
type State string

// These are the ways that a question can end.
const (
	// Answered means the agent gave an answer, or Mendwire kept a saved one.
	Answered State = "answered"
	// Unfinished means the agent had the full amount of money and still did not
	// finish.
	Unfinished State = "unfinished"
	// NotAsked means nobody asked, or the agent had less than the full amount or
	// was stopped before it used that up.
	NotAsked State = "not asked"
	// Failed means the agent or its program broke down.
	Failed State = "failed"
)

// Outcome says how the question about one vulnerability in one package ended.
type Outcome struct {
	Vulnerability string `json:"vulnerability"`
	Ecosystem     string `json:"ecosystem"`
	Package       string `json:"package"`
	State         State  `json:"state"`
	// Problem says what went wrong, or why nobody asked.
	Problem string `json:"problem,omitempty"`
}
