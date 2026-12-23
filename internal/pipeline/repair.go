package pipeline

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/yezz123/mendwire/internal/agent"
	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/fix"
	"github.com/yezz123/mendwire/internal/model"
)

// agentReady reports whether the agent may change code. The command refuses to
// start when the agent is turned on but cannot run.
func (w *worker) agentReady() bool {
	return !w.agentWaits && w.pipeline.Agent != nil && w.pipeline.Agent.Ready() == nil
}

// needsAgent reports whether the agent could improve the result and may still
// run. Tests that already failed before the update are not its problem.
func (w *worker) needsAgent(result bundle.Fix) bool {
	settings := w.pipeline.Config
	if !w.agentReady() || w.agentRuns >= settings.Limits.AgentRuns {
		return false
	}
	if result.Agent != nil && (result.Agent.Error != "" || result.Agent.Attempts >= settings.Agent.Attempts) {
		return false
	}
	return w.unsolved(result)
}

// unsolved reports whether the update broke the tests or left findings behind.
func (*worker) unsolved(result bundle.Fix) bool {
	broken := result.Tests.After == bundle.TestsFailed && result.Tests.Before != bundle.TestsFailed
	stuck := result.Outcome.Status == fix.StatusPartial || result.Outcome.Status == fix.StatusFailed
	return broken || stuck && result.Plan.Kind == model.KindPackage
}

// askAgent lets the agent edit the update once, then locks, scans and tests
// again. The earlier result stands when the agent makes things worse.
func (w *worker) askAgent(ctx context.Context, earlier bundle.Fix) (bundle.Fix, error) {
	w.agentRuns++
	record := bundle.Agent{Model: w.pipeline.Config.Agent.Model, Attempts: 1}
	if earlier.Agent != nil {
		record = *earlier.Agent
		record.Attempts++
	}
	keep := func(problem error) (bundle.Fix, error) {
		record.Error = problem.Error()
		earlier.Agent = &record
		return earlier, ctx.Err()
	}

	// Tests may have left files behind, so start from the recorded change.
	if err := w.repo.Reset(ctx); err != nil {
		return earlier, err
	}
	path := w.patchFile(earlier.Plan)
	var previous []byte
	if earlier.Patch != "" {
		if err := w.repo.Apply(ctx, path); err != nil {
			return earlier, err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return earlier, err
		}
		previous = data
	}
	answer, err := w.pipeline.Agent.Run(ctx, agent.Task{
		Dir: w.repo.Dir, Closed: w.closed, Plan: earlier.Plan, Outcome: earlier.Outcome, Failure: earlier.Tests.Output,
	})
	record.CostUSD += answer.CostUSD
	if err != nil {
		return keep(err)
	}
	record.Summary = answer.Summary
	files, err := w.repo.Changed(ctx)
	if err != nil {
		return earlier, err
	}
	if touched := bundle.Protected(files); len(touched) > 0 {
		return keep(fmt.Errorf("the agent changed protected files, so its work was discarded: %s", strings.Join(touched, ", ")))
	}
	if err := w.fixer.Sync(ctx, w.repo.Dir, earlier.Plan); err != nil {
		return keep(err)
	}
	outcome, err := w.fixer.Verify(ctx, w.repo.Dir, earlier.Plan, w.before)
	if err != nil {
		return keep(err)
	}
	outcome.Commands = earlier.Outcome.Commands
	improved := bundle.Fix{Plan: earlier.Plan, Outcome: outcome, Tests: earlier.Tests, Agent: &record}
	if err := w.record(ctx, &improved); err != nil {
		return earlier, err
	}
	if score(improved) >= score(earlier) && improved.Patch != "" {
		return improved, nil
	}
	if earlier.Patch != "" { // put the better patch back
		if err := os.WriteFile(path, previous, 0o600); err != nil {
			return earlier, err
		}
	}
	earlier.Agent = &record
	return earlier, nil
}

// score ranks results: resolving the findings counts more than passing tests.
func score(result bundle.Fix) int {
	total := map[fix.Status]int{fix.StatusFixed: 4, fix.StatusPartial: 2}[result.Outcome.Status]
	if result.Tests.After != bundle.TestsFailed {
		total++
	}
	return total
}
