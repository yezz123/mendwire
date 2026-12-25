package agent

import (
	"context"

	"github.com/yezz123/mendwire/internal/redact"
	"github.com/yezz123/mendwire/internal/triage"
	"github.com/yezz123/mendwire/skills"
)

// MistakeTask is a mistake in the project's own code that triage calls real.
type MistakeTask struct {
	Repository string // as in Task
	Dir        string
	Closed     []string
	// Rule found the mistake in File, and Problem says what the rule looks for.
	Rule, Problem, File string
	Places              []MistakePlace
	// TestCommands are how the project runs its tests.
	TestCommands []string
	// Tests are the new files that show the mistake, and Failure is what the tests
	// say because of them. Only a repair has them.
	Tests   []string
	Failure string
	// Refused is what was wrong with the last attempt.
	Refused             string
	Notes, Organization string // as in Task
	PrivateRepository   bool   // as in Task
}

// MistakePlace is a line with the mistake, and what triage says about it.
type MistakePlace struct {
	Line   int
	Reason string
	Proof  []triage.Proof
}

// ShowMistake lets the agent write a test that fails because of a mistake.
func (a *Agent) ShowMistake(ctx context.Context, task MistakeTask) (Result, error) {
	return a.mistake(ctx, skills.ShowMistake, task, struct {
		Problem, File       string
		Places              []MistakePlace
		TestCommands        []string
		Refused             string `json:",omitempty"`
		Notes, Organization string `json:",omitempty"`
	}{task.Problem, task.File, task.Places, task.TestCommands, task.Refused, redact.Text(task.Notes), redact.Text(task.Organization)})
}

// RepairMistake lets the agent change the code until that test passes.
func (a *Agent) RepairMistake(ctx context.Context, task MistakeTask) (Result, error) {
	return a.mistake(ctx, skills.RepairCode, task, struct {
		Problem, File       string
		Places              []MistakePlace
		Tests               []string
		FailureOutput       string
		Refused             string `json:",omitempty"`
		Notes, Organization string `json:",omitempty"`
	}{task.Problem, task.File, task.Places, task.Tests, task.Failure, task.Refused, redact.Text(task.Notes), redact.Text(task.Organization)})
}

func (a *Agent) mistake(ctx context.Context, skill string, task MistakeTask, data any) (Result, error) {
	const urgent = false // no rule about code is critical
	return a.change(ctx, job{dir: task.Dir, repository: task.Repository, subject: task.File, skill: skill, data: data, private: task.PrivateRepository}, task.Closed, urgent)
}
