package pipeline

import (
	"cmp"
	"context"
	"errors"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/ci"
	"github.com/yezz123/mendwire/internal/fix"
	"github.com/yezz123/mendwire/internal/gitx"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/proposal"
	"github.com/yezz123/mendwire/internal/redact"
	"github.com/yezz123/mendwire/internal/steer"
)

// followUp looks after an update that needs no new pull request. When one is
// open and the project's own CI fails on it, the agent may try to repair it.
// Otherwise the publisher tells people about it.
func (w *worker) followUp(ctx context.Context, plan fix.Plan, known settled) (bundle.Fix, error) {
	if known.occupied {
		w.places--
	}
	answered, waiting, err := w.answer(ctx, plan, known.last)
	if answered != nil {
		return *answered, err
	}
	result := bundle.Fix{Plan: plan, Skipped: cmp.Or(waiting, known.reason)}
	if err != nil {
		return result, err
	}
	if known.last.Status != proposal.Open {
		return result, nil
	}
	record := known.last.Record
	checks, err := ci.Look(ctx, w.pipeline.GitHub, w.repository.Name, record.Head, record.Base)
	if err != nil {
		w.pipeline.Log.Warn("could not read the checks of a pull request", "repository", w.repository.Name, "package", plan.Name, "error", err)
		return result, ctx.Err()
	}
	switch {
	case checks.Status == ci.Passed && record.Told == record.Head:
		result.Checks = &bundle.Checks{Commit: record.Head}
		return result, nil
	case checks.Status != ci.Failed:
		return result, nil
	}
	result.Skipped = "the project's own checks fail on the open pull request"
	result.Checks = &bundle.Checks{Commit: record.Head, Failed: checks.Failed}
	if !w.canRepair(plan, record, checks.Log) {
		return result, nil
	}
	repaired, err := w.repair(ctx, plan, record, checks.Log)
	if ctx.Err() != nil {
		return result, ctx.Err()
	}
	result.Agent = repaired.Agent
	w.tried(w.repairKey(record), repaired.Agent) // one attempt for each commit
	if err != nil {
		w.pipeline.Log.Warn("the agent could not repair a pull request", "repository", w.repository.Name, "package", plan.Name, "error", err)
		if record := repaired.Agent; record != nil { // no patch holds its work
			record.Changed, record.Summary, record.Error = false, "", cmp.Or(record.Error, redact.Text(err.Error()))
		}
		return result, w.discard(plan)
	}
	repaired.Checks = result.Checks
	return repaired, nil
}

func (w *worker) repairKey(record proposal.Record) string {
	return w.repository.Name + " checks " + record.Head
}

// canRepair reports whether the agent may work on an open pull request. Without
// a place for it, the publisher would refuse the change.
func (w *worker) canRepair(plan fix.Plan, record proposal.Record, log string) bool {
	key := w.repairKey(record)
	_, saved := w.pipeline.Memory.work(key, w.commit)
	return w.places >= 0 && w.agentReady() && log != "" && plan.Kind == model.KindPackage && !plan.Workaround &&
		record.Repairs < w.pipeline.Config.Agent.Attempts && (saved || w.agentRuns < w.mostRuns && !w.pipeline.Memory.gaveUp(key) && w.affords(plan))
}

// repair starts from what the pull request changes now, and shows the agent what
// the CI said. The result has to be a different change that passes the test
// commands. Whether the CI agrees shows in a later run.
func (w *worker) repair(ctx context.Context, plan fix.Plan, record proposal.Record, log string) (bundle.Fix, error) {
	tests, err := w.testBefore(ctx)
	if err != nil {
		return bundle.Fix{}, err
	}
	earlier := bundle.Fix{
		Plan: plan, Patch: bundle.PatchName(w.repository.Name, plan),
		Tests: bundle.Tests{Before: tests.status, After: bundle.TestsFailed, Output: log},
	}
	if earlier.Outcome, err = w.reproduce(ctx, earlier, record); err != nil {
		return earlier, err
	}
	before, err := w.savedPatch(plan)
	if err != nil {
		return earlier, err
	}
	key := w.repairKey(record)
	repaired, err := w.reuse(ctx, key, earlier, before)
	if err == nil && repaired.Agent == nil {
		if w.agentRuns >= w.mostRuns || w.pipeline.Memory.gaveUp(key) {
			return repaired, errors.New("what the agent did in the last run does not work any more")
		}
		if err := w.allow(ctx, steer.Repair, plan.Name, 1); err != nil {
			return repaired, err
		}
		if repaired, err = w.askAgent(ctx, earlier, before); err == nil {
			err = w.keep(key, repaired)
		}
	}
	switch {
	case err != nil:
		return repaired, err
	case !repaired.Agent.Changed:
		return repaired, errors.New(cmp.Or(repaired.Agent.Error, "the agent changed nothing that helps"))
	case repaired.Tests.After == bundle.TestsFailed && tests.status != bundle.TestsFailed:
		return repaired, errors.New("the tests fail after the repair")
	}
	return repaired, nil
}

// reproduce makes the change of an open pull request in the checkout, and scans
// it there.
func (w *worker) reproduce(ctx context.Context, item bundle.Fix, record proposal.Record) (fix.Outcome, error) {
	p, path := w.pipeline, w.patchFile(item.Plan)
	token, err := p.token(ctx, w.repository.Name)
	if err != nil {
		return fix.Outcome{}, err
	}
	base := "" // the pull request is one commit
	if record.Rounds > 0 {
		base = record.Base // each round can have added one
	}
	if err := gitx.SavePatch(ctx, p.Runner, p.CloneURL(w.repository.Name), proposal.Branch(item.Plan), base, record.Head, token, path); err != nil {
		return fix.Outcome{}, err
	}
	if _, err := w.restore(ctx, item); err != nil {
		return fix.Outcome{}, err
	}
	// The default branch may have moved since then. The same change makes another
	// patch there, which must not look like work of the agent.
	if err := w.repo.WritePatch(ctx, path); err != nil {
		return fix.Outcome{}, err
	}
	return w.fixer.Verify(ctx, w.repo.Dir, item.Plan, w.before)
}
