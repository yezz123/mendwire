package bundle

import (
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/workflow"
)

// Whoever controls the run job controls this list. It must not reach any other
// file, or any other kind of change.
func TestReadChecksTheWorkflows(t *testing.T) {
	t.Parallel()
	const file = ".github/workflows/ci.yml"
	before, after := strings.Repeat("a", 64), strings.Repeat("b", 64)
	pin := []workflow.Problem{{Rule: workflow.Unpinned, Line: 3}}
	tests := map[string]struct {
		changes []WorkflowChange
		problem string
	}{
		"a repair":              {[]WorkflowChange{{file, pin, before, after}}, ""},
		"another file":          {[]WorkflowChange{{".github/dependabot.yml", pin, before, after}}, "is not a workflow"},
		"a way out":             {[]WorkflowChange{{".github/workflows/../../x.yml", pin, before, after}}, "is not a workflow"},
		"twice the same":        {[]WorkflowChange{{file, pin, before, after}, {file, pin, before, after}}, "changes twice"},
		"another rule":          {[]WorkflowChange{{file, []workflow.Problem{{Rule: "template-injection", Line: 3}}, before, after}}, "there is no repair"},
		"no line":               {[]WorkflowChange{{file, []workflow.Problem{{Rule: workflow.Unpinned}}, before, after}}, "there is no repair"},
		"no repair":             {[]WorkflowChange{{file, nil, before, after}}, "has 0 repairs"},
		"far too many repairs":  {[]WorkflowChange{{file, make([]workflow.Problem, maxProblems+1), before, after}}, "has 10001 repairs"},
		"text instead of a sum": {[]WorkflowChange{{file, pin, before, "on: push"}}, "sums"},
		"no change":             {[]WorkflowChange{{file, pin, before, before}}, "sums"},
		"far too many files":    {make([]WorkflowChange, maxWorkflows+1), "too many"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			if err := Write(dir, Bundle{Repositories: []Repository{{Name: "acme/web", Workflows: Workflows{Changes: tt.changes}}}}); err != nil {
				t.Fatal(err)
			}
			_, err := Read(dir)
			if tt.problem == "" && err != nil || tt.problem != "" && (err == nil || !strings.Contains(err.Error(), tt.problem)) {
				t.Errorf("err = %v, want %q", err, tt.problem)
			}
		})
	}
}
