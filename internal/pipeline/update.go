package pipeline

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/fix"
	"github.com/yezz123/mendwire/internal/gitx"
	"github.com/yezz123/mendwire/internal/proposal"
	"github.com/yezz123/mendwire/internal/redact"
	"github.com/yezz123/mendwire/internal/report"
	"github.com/yezz123/mendwire/internal/scan"
	"github.com/yezz123/mendwire/internal/triage"
)

// worker prepares updates in one checkout, one after the other.
type worker struct {
	pipeline   *Pipeline
	repository config.Repository
	repo       *gitx.Repo
	fixer      *fix.Fixer
	before     scan.Result
	commit     string // what the checkout is at
	bundleDir  string
	closed     []string // files that the agent must not see
	agentWaits bool     // because nobody knows which files these are
	answers    []triage.Answer

	// privacy is what GitHub said about the repository, asked at most once.
	privacy struct{ asked, private bool }

	testsBefore *testRun // without any update
	agentRuns   int      // how often the agent has started
	mostRuns    int      // how often it may start
	handled     map[string]bool
	// places is how many more updates may have a pull request, a new or an open
	// one. The most urgent take them first. Updates that never work, or that a
	// person declined, cannot hold up the rest.
	places int
}

// seen reports whether the worker has looked at a plan already.
func (w *worker) seen(plan fix.Plan) bool { return w.handled[w.patchFile(plan)] }

func (w *worker) see(plans []fix.Plan) {
	if w.handled == nil {
		w.handled = map[string]bool{}
	}
	for _, plan := range plans {
		w.handled[w.patchFile(plan)] = true
	}
}

// updates handles the plans in order, until every place is taken. The rest
// waits for a later run.
func (w *worker) updates(ctx context.Context, plans []fix.Plan) (made []bundle.Fix, postponed int, err error) {
	w.see(plans)
	for i, plan := range plans {
		if w.places <= 0 {
			older, waiting, err := w.lookAfter(ctx, plans[i:])
			return append(made, older...), waiting, err
		}
		result, err := w.update(ctx, plan)
		if err != nil {
			return made, 0, err
		}
		made = append(made, result)
	}
	return made, 0, nil
}

// update looks after an update that is settled already, or prepares it. When the
// last pull request fixes only a part or breaks the tests, it tries again.
func (w *worker) update(ctx context.Context, plan fix.Plan) (bundle.Fix, error) {
	known := w.settled(ctx, plan)
	if known.reason != "" && known.last.Finished() {
		return w.followUp(ctx, plan, known)
	}
	result, err := w.prepare(ctx, plan, known)
	if known.reason != "" && (err != nil || result.Patch == "" || !known.behind(result)) {
		if err != nil {
			w.pipeline.Log.Warn("could not try an update again", "repository", w.repository.Name, "package", plan.Name, "error", err)
		}
		if err := cmp.Or(ctx.Err(), w.discard(plan)); err != nil {
			return result, err
		}
		return w.followUp(ctx, plan, known)
	}
	if err == nil {
		result, err = w.improve(ctx, result)
	}
	if err != nil {
		return w.drop(ctx, result, fix.StatusUnknown, err)
	}
	if result.Patch != "" {
		w.places--
	}
	return result, nil
}

// lookAfter handles the plans for which there is no place. It makes nothing new,
// but an older pull request can still have news. The branches show which plans
// have one: asking GitHub about every plan could use up its rate limit.
func (w *worker) lookAfter(ctx context.Context, plans []fix.Plan) (older []bundle.Fix, waiting int, err error) {
	token, err := w.pipeline.token(ctx, w.repository.Name)
	var branches []string
	if err == nil {
		branches, err = gitx.Branches(ctx, w.pipeline.Runner, w.pipeline.CloneURL(w.repository.Name), token)
	}
	if err != nil {
		w.pipeline.Log.Warn("could not look for older pull requests", "repository", w.repository.Name, "error", err)
	}
	for _, plan := range plans {
		var known settled
		if slices.ContainsFunc(proposal.Names(plan), func(named fix.Plan) bool { return slices.Contains(branches, proposal.Branch(named)) }) {
			known = w.settled(ctx, plan)
		}
		if known.reason == "" {
			waiting++
			continue
		}
		result, err := w.followUp(ctx, plan, known)
		if err != nil {
			return older, waiting, err
		}
		older = append(older, result)
	}
	return older, waiting, nil
}

// drop makes a result propose nothing, and says why.
func (w *worker) drop(ctx context.Context, result bundle.Fix, status fix.Status, reason error) (bundle.Fix, error) {
	if ctx.Err() != nil { // somebody stopped the run
		return result, ctx.Err()
	}
	if err := w.discard(result.Plan); err != nil {
		return result, err
	}
	result.Patch = ""
	result.Outcome = fix.Outcome{Status: status, Remaining: result.Plan.Findings, Detail: redact.Text(reason.Error())}
	return result, nil
}

// settled says why an update needs no new pull request.
type settled struct {
	reason   string // empty when there is work to do
	occupied bool   // it takes one of the places for open pull requests
	last     proposal.Proposal
}

// behind reports whether a new attempt gets further than the last pull request.
func (s settled) behind(result bundle.Fix) bool { return s.last.Behind(proposal.Next(result)) }

// settled looks at what already happened to an update.
func (w *worker) settled(ctx context.Context, plan fix.Plan) settled {
	client := w.pipeline.GitHub
	if client == nil {
		return settled{}
	}
	existing, err := proposal.Find(ctx, client, w.repository.Name, plan)
	current := false
	if err == nil {
		current, err = existing.UpToDate(ctx, client, w.repository.Name, plan)
	}
	if err != nil {
		// The publisher looks again with its own token, so this only costs time.
		w.pipeline.Log.Warn("could not read pull requests, so the update counts as new", "repository", w.repository.Name, "package", plan.Name, "error", err)
		return settled{}
	}
	if reason := existing.Status.Settled(); reason != "" {
		return settled{reason: reason, occupied: existing.Status == proposal.Edited, last: existing}
	}
	if current {
		reason := "a pull request is open"
		if existing.Record.Left > 0 {
			reason += ", but only a part can be fixed"
		}
		return settled{reason: reason, occupied: true, last: existing}
	}
	return settled{}
}

// prepare makes one update and tests it. There is no patch when it cannot get
// further than the last pull request: the tests would tell nothing new.
func (w *worker) prepare(ctx context.Context, plan fix.Plan, known settled) (bundle.Fix, error) {
	result := bundle.Fix{Plan: plan, Tests: bundle.Tests{Before: bundle.TestsSkipped, After: bundle.TestsSkipped}}
	tests, err := w.testBefore(ctx)
	if err != nil {
		return result, err
	}
	result.Tests.Before = tests.status

	if err := w.repo.Reset(ctx); err != nil {
		return result, err
	}
	if result.Outcome, err = w.fixer.Apply(ctx, w.repo.Dir, plan, w.before); err != nil {
		return result, err
	}
	if known.reason == "" || known.behind(result) {
		err = w.record(ctx, &result)
	}
	return result, err
}

// memoryKey names a plan for the memory.
func (w *worker) memoryKey(plan fix.Plan) string {
	return w.repository.Name + " " + proposal.ID(plan)
}

// tried remembers that the agent had its chance. A run that never asked it uses
// nothing up.
func (w *worker) tried(key string, record *bundle.Agent) {
	if record != nil && record.Attempts > 0 {
		w.pipeline.Memory.giveUp(key)
	}
}

// record saves the current change as a patch and then tests it. The order
// matters: tests may write files that do not belong in the patch.
func (w *worker) record(ctx context.Context, result *bundle.Fix) error {
	result.Patch = ""
	result.Tests.After, result.Tests.Output = bundle.TestsSkipped, ""
	if err := w.discard(result.Plan); err != nil { // the folder can hold one of an earlier run
		return err
	}
	if !slices.Contains([]fix.Status{fix.StatusFixed, fix.StatusPartial, fix.StatusWorkaround}, result.Outcome.Status) {
		return nil
	}
	files, err := w.repo.Changed(ctx)
	if err != nil {
		return err
	}
	if len(files) == 0 { // a feed took the vulnerability back since the first scan
		result.Outcome.Detail = cmp.Or(result.Outcome.Detail, "the update changed no file")
		return nil
	}
	if touched := bundle.Protected(files); len(touched) > 0 { // the publisher would refuse the change
		result.Outcome = fix.Outcome{
			Status: fix.StatusUnsupported, Remaining: result.Plan.Findings,
			Detail: "a person has to make this update, because it changes " + report.Shorten(strings.Join(touched, ", "), 300),
		}
		return nil
	}
	if err := w.repo.WritePatch(ctx, w.patchFile(result.Plan)); err != nil {
		return err
	}
	name := bundle.PatchName(w.repository.Name, result.Plan)
	if err := bundle.CheckPatch(w.bundleDir, name); err != nil {
		return fmt.Errorf("the change cannot be proposed: %w", err)
	}
	result.Patch = name
	if err := w.repo.Commit(ctx, "Update "+result.Plan.Name); err != nil {
		return err
	}
	run := w.test(ctx)
	result.Tests.After = run.status
	if run.status == bundle.TestsFailed {
		result.Tests.Output = run.output
	}
	return ctx.Err()
}

// patchFile is where the change that a plan makes is saved.
func (w *worker) patchFile(plan fix.Plan) string {
	return filepath.Join(w.bundleDir, bundle.PatchName(w.repository.Name, plan))
}

// savedPatch reads the patch of a plan. It is empty when there is none.
func (w *worker) savedPatch(plan fix.Plan) ([]byte, error) {
	patch, err := os.ReadFile(w.patchFile(plan))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return patch, err
}

// discard deletes the patch of a plan, if there is one, so nobody applies it by
// mistake.
func (w *worker) discard(plan fix.Plan) error {
	if err := os.Remove(w.patchFile(plan)); !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

type testRun struct {
	status bundle.TestStatus
	output string
}

// testBefore runs the tests without any update, once for all updates.
func (w *worker) testBefore(ctx context.Context) (testRun, error) {
	if w.testsBefore == nil {
		if err := w.repo.Reset(ctx); err != nil {
			return testRun{}, err
		}
		run := w.test(ctx)
		w.testsBefore = &run
	}
	return *w.testsBefore, ctx.Err()
}

// test runs the project's test commands, stopping at the first failure. They see
// what a new checkout of the change would hold: no patch has ignored files, so with
// those of an earlier run or of the agent, the tests could pass only here.
func (w *worker) test(ctx context.Context) testRun {
	if len(w.repository.Test) == 0 {
		return testRun{status: bundle.TestsSkipped}
	}
	if err := w.repo.DeleteIgnored(ctx); err != nil { // some can be read-only, such as Go's module cache
		w.pipeline.Log.Warn("could not delete every ignored file before the tests", "repository", w.repository.Name, "error", err)
	}
	for _, line := range w.repository.Test {
		output, err := w.pipeline.Runner.Run(ctx, execx.Command{
			Dir: w.repo.Dir, Name: "sh", Args: []string{"-c", line}, Timeout: w.pipeline.Config.Limits.TestTimeout,
			// actions/setup-go leaves "local" here, and an update of Go itself would then
			// be tested with the old version.
			Env: []string{"CI=true", "GOTOOLCHAIN=auto"},
		})
		if err != nil {
			const maxOutput = 8000
			output = redact.Text(output) // before cutting, which could split a key
			output = strings.ToValidUTF8(output[max(0, len(output)-maxOutput):], "")
			return testRun{bundle.TestsFailed, fmt.Sprintf("$ %s\n%s\n%v", line, strings.TrimSpace(output), err)}
		}
	}
	return testRun{status: bundle.TestsPassed}
}
