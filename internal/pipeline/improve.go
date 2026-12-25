package pipeline

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/agent"
	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/fix"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/redact"
	"github.com/yezz123/mendwire/internal/steer"
	"github.com/yezz123/mendwire/internal/triage"
)

// agentReady reports whether the agent may change code. The command refuses to
// start when the agent is turned on but cannot run.
func (w *worker) agentReady() bool {
	return !w.agentWaits && w.pipeline.Agent != nil && w.pipeline.Agent.Ready() == nil
}

// affords reports whether the agent may work on a plan with what is left of the
// month's money. When it may not, that shows in the overview of the run.
func (w *worker) affords(plan fix.Plan) bool { return w.pays(1, pressing(plan)) }

// noMoney is why nothing was tried.
const noMoney = "too little is left of this month's money for AI, so the agent did not start"

// pays reports whether there is enough for so many runs of the agent.
func (w *worker) pays(runs int, urgent bool) bool {
	purse := w.pipeline.Agent.Purse
	if purse.Has(float64(runs)*w.pipeline.Config.Agent.MaxBudgetUSD, urgent) {
		return true
	}
	purse.Refuse()
	return false
}

// pressing reports whether a plan is for something that cannot wait for the next
// month.
func pressing(plan fix.Plan) bool { return slices.ContainsFunc(plan.Findings, triage.Pressing) }

// improve asks the agent to work on an update, until that solves it or no attempt
// is left.
func (w *worker) improve(ctx context.Context, result bundle.Fix) (bundle.Fix, error) {
	if !w.unsolved(result) {
		return result, nil
	}
	key := w.memoryKey(result.Plan)
	alone, err := w.savedPatch(result.Plan)
	if err != nil {
		return result, err
	}
	if result, err = w.reuse(ctx, key, result, alone); err != nil || w.pipeline.Memory.gaveUp(key) {
		return result, err
	}
	for w.needsAgent(result) {
		if w.allow(ctx, steer.Repair, result.Plan.Name, 1) != nil {
			return result, ctx.Err()
		}
		if result, err = w.askAgent(ctx, result, alone); err != nil {
			return result, err
		}
		if err := w.keep(key, result); err != nil {
			return result, err
		}
	}
	if record := result.Agent; record != nil && record.Error != "" {
		w.pipeline.Log.Warn("the agent's last attempt failed", "repository", w.repository.Name, "package", result.Plan.Name, "error", record.Error)
	}
	if w.unsolved(result) {
		w.tried(key, result.Agent)
	}
	return result, nil
}

// allow returns nil when the agent may work on something. A person can have to say
// yes first, which covers all attempts of each step.
func (w *worker) allow(ctx context.Context, kind steer.Kind, subject string, steps int) error {
	settings := w.pipeline.Config.Agent
	return w.pipeline.Steer.Allow(ctx, steer.Job{
		Kind: kind, Repository: w.repository.Name, Subject: subject, MostUSD: float64(steps*settings.Attempts) * settings.MaxBudgetUSD,
	})
}

// keep saves work of the agent at once. It is paid for, and the run can be stopped
// before the project is finished.
func (w *worker) keep(key string, result bundle.Fix) error {
	if result.Agent == nil || !result.Agent.Changed {
		return nil
	}
	patch, err := w.savedPatch(result.Plan)
	if err != nil {
		return err
	}
	w.pipeline.Memory.keepWork(key, work{Commit: w.commit, Patch: patch, Agent: *result.Agent})
	w.pipeline.save()
	return nil
}

// reuse takes over what the agent changed in a run that was stopped. The change is
// checked again like new work, and the earlier result stays when it does not hold,
// or when there is none.
func (w *worker) reuse(ctx context.Context, key string, earlier bundle.Fix, alone []byte) (bundle.Fix, error) {
	saved, known := w.pipeline.Memory.work(key, w.commit)
	if !known {
		return earlier, nil
	}
	record := saved.again()
	before := earlier
	before.Agent = &record
	err := w.takeOver(ctx, earlier.Plan, saved.Patch)
	var result bundle.Fix
	if err == nil {
		result, err = w.checkAgent(ctx, before, alone, record.Summary)
	}
	if err != nil {
		w.pipeline.Log.Warn("a saved change by the agent does not hold any more", "repository", w.repository.Name, "package", earlier.Plan.Name, "error", redact.Text(err.Error()))
		return earlier, errors.Join(ctx.Err(), w.putBack(earlier, alone))
	}
	return result, nil
}

// takeOver makes a saved change in a clean checkout.
func (w *worker) takeOver(ctx context.Context, plan fix.Plan, patch []byte) error {
	if err := os.WriteFile(w.patchFile(plan), patch, 0o600); err != nil {
		return err
	}
	if err := w.repo.Reset(ctx); err != nil {
		return err
	}
	return w.repo.Apply(ctx, w.patchFile(plan))
}

// needsAgent reports whether the agent could improve the result and may still
// run. Tests that already failed before the update are not its problem.
func (w *worker) needsAgent(result bundle.Fix) bool {
	settings := w.pipeline.Config
	if !w.agentReady() || w.agentRuns >= w.mostRuns {
		return false
	}
	if result.Agent != nil && (result.Agent.Error != "" || result.Agent.Attempts >= settings.Agent.Attempts) {
		return false
	}
	return w.unsolved(result) && w.affords(result.Plan)
}

// unsolved reports whether the update broke the tests or left findings behind.
func (*worker) unsolved(result bundle.Fix) bool {
	stuck := result.Outcome.Status == fix.StatusPartial || result.Outcome.Status == fix.StatusFailed
	return result.Tests.Broken() || stuck && result.Plan.Kind == model.KindPackage
}

// askAgent lets the agent edit the update once, then locks, scans and tests
// again. The earlier result stands when that does not help, and the agent is not
// asked again then: it would get the same question. Alone is the patch without
// any work of the agent, to see whether some of it is left.
func (w *worker) askAgent(ctx context.Context, earlier bundle.Fix, alone []byte) (bundle.Fix, error) {
	patch, err := w.restore(ctx, earlier)
	if err != nil {
		return earlier, err
	}
	record := bundle.Agent{Model: w.pipeline.Config.Agent.Model} // or the one that takes over
	if earlier.Agent != nil {
		record = *earlier.Agent
	}
	earlier.Agent = &record

	notes, organization, private := w.facts(ctx)
	answer, err := w.pipeline.Agent.Run(ctx, agent.Task{
		Repository: w.repository.Name, Dir: w.repo.Dir, Closed: w.closed, Plan: earlier.Plan, Outcome: earlier.Outcome, Failure: earlier.Tests.Output,
		Answers: w.learned(ctx, earlier.Plan), Notes: notes, Organization: organization, PrivateRepository: private, Urgent: pressing(earlier.Plan),
	})
	w.count(&record, answer, err)
	var improved bundle.Fix
	if err == nil {
		improved, err = w.checkAgent(ctx, earlier, patch, answer.Summary)
	}
	if err != nil { // a problem of the agent's work, so the update without it stays
		record.Error = redact.Text(err.Error())
		return earlier, errors.Join(ctx.Err(), w.putBack(earlier, patch))
	}

	after, err := w.savedPatch(improved.Plan)
	switch {
	case bytes.Equal(after, patch):
		record.Error = "nothing was left of its change after the dependencies were locked again"
	case bytes.Equal(after, alone):
		record.Changed, record.Summary = false, ""
	default:
		record.Changed, record.Summary = true, strings.TrimSpace(record.Summary+"\n"+answer.Summary)
	}
	return improved, err
}

// count adds one run of the agent to the record of its work. A model that did no
// work, for example because its provider is down, had no attempt.
func (w *worker) count(record *bundle.Agent, reply agent.Result, err error) {
	w.agentRuns++
	record.CostUSD += reply.CostUSD
	if reply.Model != "" && (err == nil || !record.Changed) { // an earlier change keeps its author
		record.Model = reply.Model
	}
	if !errors.Is(err, agent.ErrUnavailable) {
		record.Attempts++
	}
}

// restore puts a recorded change back into a clean checkout, because tests may
// have left files behind. It returns the patch.
func (w *worker) restore(ctx context.Context, item bundle.Fix) ([]byte, error) {
	if err := w.repo.Reset(ctx); err != nil || item.Patch == "" {
		return nil, err
	}
	path := w.patchFile(item.Plan)
	if err := w.repo.Apply(ctx, path); err != nil {
		return nil, err
	}
	return os.ReadFile(path)
}

// checkAgent makes a result of what the agent left in the checkout. It has to
// keep to the rules, and is then locked, scanned and tested like every update.
// Patch is the change before the agent worked on it, and reply its last message.
func (w *worker) checkAgent(ctx context.Context, earlier bundle.Fix, patch []byte, reply string) (bundle.Fix, error) {
	result := bundle.Fix{Plan: earlier.Plan, Tests: earlier.Tests, Agent: earlier.Agent}
	files, err := w.repo.Changed(ctx)
	if err != nil {
		return result, err
	}
	if touched := bundle.Protected(files); len(touched) > 0 {
		return result, fmt.Errorf("it changed protected files, so its work was discarded: %s", strings.Join(touched, ", "))
	}
	// After this, a package manager can change the lockfile without the agent.
	if err := w.repo.WritePatch(ctx, w.patchFile(result.Plan)); err != nil {
		return result, err
	}
	if now, err := w.savedPatch(result.Plan); err != nil {
		return result, err
	} else if bytes.Equal(now, patch) {
		return result, fmt.Errorf("it changed nothing, and said: %s", reply)
	}
	if err := w.fixer.Sync(ctx, w.repo.Dir, result.Plan); err != nil {
		return result, err
	}
	if result.Outcome, err = w.fixer.Verify(ctx, w.repo.Dir, result.Plan, w.before); err != nil {
		return result, err
	}
	result.Outcome.Commands = earlier.Outcome.Commands
	if err := w.record(ctx, &result); err != nil {
		return result, err
	}
	if result.Patch == "" || score(result) < score(earlier) {
		return result, errors.New("its change did not help, so it was discarded")
	}
	return result, nil
}

// putBack makes the patch of a result the saved one again, after the agent's
// work took its place.
func (w *worker) putBack(item bundle.Fix, patch []byte) error {
	if item.Patch == "" {
		return w.discard(item.Plan)
	}
	return os.WriteFile(w.patchFile(item.Plan), patch, 0o600)
}

// score ranks results: resolving the findings counts more than passing tests.
func score(result bundle.Fix) int {
	total := map[fix.Status]int{fix.StatusFixed: 4, fix.StatusPartial: 2}[result.Outcome.Status]
	if result.Tests.After != bundle.TestsFailed {
		total++
	}
	return total
}
