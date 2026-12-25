package bundle

import (
	"errors"
	"fmt"
	"regexp"

	"github.com/yezz123/mendwire/internal/workflow"
)

// Workflows says what can be repaired in a project's workflows.
type Workflows struct {
	Changes []WorkflowChange `json:"changes,omitempty"`
	// Left is for the summary of the run. Nobody else reads it.
	Left []WorkflowLeft `json:"left,omitempty"`
}

// WorkflowChange names the repairs of one file. It never holds the new text,
// because the run job executes code of strangers, and GitHub runs a workflow
// before anybody has read it. The publisher makes the repairs again, and the sums
// only tell whether both jobs mean the same.
type WorkflowChange struct {
	File     string             `json:"file"`
	Problems []workflow.Problem `json:"problems"`
	Before   string             `json:"before"`
	After    string             `json:"after"`
}

// WorkflowLeft is a problem that a person has to solve.
type WorkflowLeft struct {
	workflow.Problem
	File   string `json:"file"`
	Reason string `json:"reason"`
}

// Limits for one project, far above what real ones have.
const (
	maxWorkflows = 1000
	maxProblems  = 10_000 // in one file
)

var sumPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

func (w Workflows) check() error {
	if len(w.Changes) > maxWorkflows {
		return errors.New("too many workflows change")
	}
	var problems []error
	seen := map[string]bool{}
	for _, change := range w.Changes {
		if seen[change.File] {
			problems = append(problems, fmt.Errorf("the workflow %q changes twice", change.File))
		}
		seen[change.File] = true
		problems = append(problems, change.check())
	}
	return errors.Join(problems...)
}

func (c WorkflowChange) check() error {
	switch {
	case !workflow.IsFile(c.File):
		return fmt.Errorf("%q is not a workflow", c.File)
	case !sumPattern.MatchString(c.Before) || !sumPattern.MatchString(c.After) || c.Before == c.After:
		return fmt.Errorf("the sums of %q are wrong", c.File)
	case len(c.Problems) == 0 || len(c.Problems) > maxProblems:
		return fmt.Errorf("%q has %d repairs", c.File, len(c.Problems))
	}
	for _, problem := range c.Problems {
		if !workflow.CanRepair(problem.Rule) || problem.Line < 1 {
			return fmt.Errorf("there is no repair for %q in line %d", problem.Rule, problem.Line)
		}
	}
	return nil
}
