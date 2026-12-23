// Package pipeline checks many repositories and prepares their updates. It
// reads from GitHub but never writes to it.
package pipeline

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/yezz123/mendwire/internal/agent"
	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/fix"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/gitx"
	"github.com/yezz123/mendwire/internal/inventory"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/proposal"
	"github.com/yezz123/mendwire/internal/scan"
	"github.com/yezz123/mendwire/internal/scanner"
	"github.com/yezz123/mendwire/internal/source"
	"github.com/yezz123/mendwire/internal/triage"
)

// Pipeline runs the whole read-only part of Mendwire.
type Pipeline struct {
	Config config.Config
	Engine *scan.Engine
	Tools  execx.Runner
	Images fix.Images
	Agent  *agent.Agent
	// Triager finds out which findings matter. It may be nil.
	Triager *triage.Triager
	// CloneURL returns the address of a repository.
	CloneURL func(name string) string
	// ReadToken may be empty when every repository is public.
	ReadToken string
	// GitHub reads the pull requests that are already there. Without it, every
	// update is prepared again.
	GitHub *github.Client
	// Memory may be nil.
	Memory *Memory
	// Scanner runs other tools. It may be nil.
	Scanner *scanner.Scanner
	Log     *slog.Logger
}

// Run checks every configured repository and writes a bundle to dir. One
// repository failing does not stop the others; its error is in the bundle.
func (p *Pipeline) Run(ctx context.Context, dir string) (bundle.Bundle, error) {
	result := bundle.Bundle{StartedAt: time.Now().UTC(), Repositories: make([]bundle.Repository, len(p.Config.Repositories))}
	work, err := os.MkdirTemp("", "mendwire-")
	if err != nil {
		return result, err
	}
	defer func() {
		if err := removeAll(work); err != nil {
			p.Log.Warn("could not delete the checkouts", "error", err)
		}
	}()

	p.Scanner.Prepare(ctx, filepath.Join(work, "scanner"))

	var group errgroup.Group
	group.SetLimit(p.Config.Limits.Parallel)
	for i, repository := range p.Config.Repositories {
		group.Go(func() error {
			started := time.Now()
			outcome, err := p.repository(ctx, repository, filepath.Join(work, strconv.Itoa(i)), dir)
			if err != nil {
				outcome.Error = err.Error()
			}
			outcome.Name, outcome.Seconds = repository.Name, time.Since(started).Seconds()
			result.Repositories[i] = outcome
			p.Log.Info("checked", "repository", repository.Name, "findings", len(outcome.Scan.Findings),
				"updates", len(outcome.Fixes), "seconds", int(outcome.Seconds), "error", outcome.Error)
			return nil
		})
	}
	_ = group.Wait() // failures are recorded per repository
	if err := ctx.Err(); err != nil {
		return result, err
	}
	result.FinishedAt = time.Now().UTC()
	return result, bundle.Write(dir, result)
}

// removeAll also deletes read-only folders, such as Go's module cache.
func removeAll(dir string) error {
	_ = filepath.WalkDir(dir, func(path string, entry os.DirEntry, err error) error {
		if err == nil && entry.IsDir() {
			_ = os.Chmod(path, 0o700) //nolint:gosec // folders need the execute bit
		}
		return nil
	})
	return os.RemoveAll(dir)
}

func (p *Pipeline) repository(ctx context.Context, repository config.Repository, checkout, bundleDir string) (bundle.Repository, error) {
	repo, outcome, check, err := p.checkout(ctx, repository, checkout)
	if err != nil {
		return outcome, err
	}
	weaknesses, closed, waits := p.weaknesses(ctx, repository, checkout)
	outcome.Weaknesses = weaknesses
	if p.Triager != nil && waits != nil {
		outcome.Triage.Problems = append(outcome.Triage.Problems, waits.Error())
	} else if p.Triager != nil && outcome.Scan.Complete() {
		outcome.Triage, err = p.Triager.Run(ctx, triage.Request{
			Repository: repository.Name, Dir: checkout, Findings: outcome.Scan.Findings, Notes: repository.Facts, Accepted: outcome.Scan.Ignored, Closed: closed,
		})
		if err != nil { // the findings are still good without answers
			outcome.Triage.Problems = append(outcome.Triage.Problems, err.Error())
		}
	}
	if p.Config.Mode == config.ModeReport {
		return outcome, nil
	}
	if !outcome.Scan.Complete() {
		return outcome, fmt.Errorf("the scan is incomplete, so no updates were made: %s", strings.Join(outcome.Scan.Problems, "; "))
	}

	var answers []triage.Answer
	if p.Config.Triage.Mode.Leads() {
		answers = outcome.Triage.Answers
	}
	plans := fix.Plans(triage.Urgent(outcome.Scan, answers, p.Config.Threshold(), true))
	worker := &worker{
		pipeline: p, repository: repository, repo: repo, before: outcome.Scan, bundleDir: bundleDir, closed: closed, agentWaits: waits != nil,
		fixer: &fix.Fixer{Runner: p.Tools, Images: p.Images, Scan: check},
	}
	ready := 0
	for i, plan := range plans {
		// Open pull requests count, and so do updates that worked. Ones that
		// never work, or that a person declined, cannot hold up the rest.
		if ready == p.Config.Limits.PullRequests {
			outcome.Postponed = len(plans) - i
			break
		}
		decided := worker.decided(ctx, plan)
		if decided.reason != "" {
			if decided.occupied {
				ready++
			}
			result, err := worker.followUp(ctx, plan, decided)
			if err != nil {
				return outcome, err
			}
			outcome.Fixes = append(outcome.Fixes, result)
			continue
		}
		prepared, err := worker.prepare(ctx, plan)
		if err != nil {
			if ctx.Err() != nil {
				return outcome, ctx.Err()
			}
			prepared = bundle.Fix{Plan: plan, Outcome: fix.Outcome{Status: fix.StatusFailed, Remaining: plan.Findings, Detail: err.Error()}}
		}
		if prepared.Patch != "" {
			ready++
		}
		outcome.Fixes = append(outcome.Fixes, prepared)
	}
	if !p.Config.Triage.Mode.Leads() || !worker.agentReady() {
		return outcome, nil
	}
	made, err := worker.workarounds(ctx, outcome, p.Config.Limits.PullRequests-ready)
	outcome.Fixes = append(outcome.Fixes, made...)
	return outcome, err
}

// agentReady reports whether the agent may change code. The command refuses to
// start when the agent is turned on but cannot run.
func (w *worker) agentReady() bool {
	return !w.agentWaits && w.pipeline.Agent != nil && w.pipeline.Agent.Ready() == nil
}

// weaknesses looks for secrets and unsafe workflows. It also returns the files
// that hold a secret, which the agent must not see, even when the configuration
// leaves them out. A person can accept one, and that opens the file. If nobody
// could look for secrets, waits says why the agent must not start.
func (p *Pipeline) weaknesses(ctx context.Context, repository config.Repository, dir string) (found scanner.Weaknesses, closed []string, waits error) {
	found = p.Scanner.Weaknesses(ctx, dir)
	found.Accept(p.Config.IgnoredIn(repository.Name), time.Now())
	closed = found.Secrets()
	found.Exclude(p.Config.Reading(repository).Exclude)
	if p.Config.Scanners.Gitleaks && !slices.Contains(found.Checked, scanner.Gitleaks) {
		waits = errors.New("the agent did not start, because nothing could check for secrets that it must not see")
	}
	return found, closed, waits
}

// Look checks some repositories and asks the agent about the findings that a
// person's report covers. It changes nothing.
func (p *Pipeline) Look(ctx context.Context, repositories []config.Repository, text string, covers func(model.Finding) bool) ([]bundle.Repository, error) {
	work, err := os.MkdirTemp("", "mendwire-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(work)
	p.Scanner.Prepare(ctx, filepath.Join(work, "scanner"))
	results := make([]bundle.Repository, 0, len(repositories))
	for i, repository := range repositories {
		dir := filepath.Join(work, strconv.Itoa(i))
		_, outcome, _, err := p.checkout(ctx, repository, dir)
		var closed []string
		if err == nil {
			_, closed, err = p.weaknesses(ctx, repository, dir)
		}
		if err == nil {
			covered := slices.DeleteFunc(slices.Clone(outcome.Scan.Findings), func(finding model.Finding) bool { return !covers(finding) })
			outcome.Triage, err = p.Triager.Run(ctx, triage.Request{
				Repository: repository.Name, Dir: dir, Findings: covered, Notes: repository.Facts, Accepted: outcome.Scan.Ignored, Closed: closed, Report: text,
			})
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			outcome.Error = err.Error()
		}
		results = append(results, outcome)
	}
	return results, nil
}

type checker func(ctx context.Context, dir string) (scan.Result, error)

// checker returns how to scan a repository, with the settings that apply to it
// and what Trivy reported about it.
func (p *Pipeline) checker(repository config.Repository, trivy *source.Trivy) checker {
	engine := *p.Engine
	if trivy != nil {
		engine.Reports = append(slices.Clone(engine.Reports), trivy)
	}
	engine.Ignore = p.Config.IgnoredIn(repository.Name)
	reading := p.Config.Reading(repository)
	return func(ctx context.Context, dir string) (scan.Result, error) {
		found, err := inventory.Project(dir, reading)
		if err != nil {
			return scan.Result{}, err
		}
		return engine.Scan(ctx, found), nil
	}
}

// checkout clones a repository and scans it. None of the project's own code has
// run then. It also returns how to scan the checkout again after a change.
func (p *Pipeline) checkout(ctx context.Context, repository config.Repository, dir string) (*gitx.Repo, bundle.Repository, checker, error) {
	outcome := bundle.Repository{Name: repository.Name}
	repo, err := gitx.Clone(ctx, p.Tools, p.CloneURL(repository.Name), repository.Branch, p.ReadToken, dir)
	if err != nil {
		return nil, outcome, nil, err
	}
	if outcome.Commit, err = repo.Head(ctx); err != nil {
		return nil, outcome, nil, err
	}
	if outcome.Branch, err = repo.Branch(ctx); err != nil {
		return nil, outcome, nil, err
	}
	trivy, trivyErr := p.Scanner.Vulnerabilities(ctx, dir, p.Config.Reading(repository).Exclude)
	if outcome.Scan, err = p.checker(repository, trivy)(ctx, dir); err != nil {
		return nil, outcome, nil, err
	}
	if trivyErr != nil { // without its answer, finding nothing would mean little
		outcome.Scan.Problems = append(outcome.Scan.Problems, trivyErr.Error())
	}
	if trivy != nil {
		trivy = trivy.After(outcome.Scan.Found)
	}
	return repo, outcome, p.checker(repository, trivy), nil
}

// worker prepares updates in one checkout, one after the other.
type worker struct {
	pipeline   *Pipeline
	repository config.Repository
	repo       *gitx.Repo
	fixer      *fix.Fixer
	before     scan.Result
	bundleDir  string
	closed     []string // files that the agent must not see
	agentWaits bool     // because nobody knows which files these are

	baseline  *testRun
	agentRuns int
}

// decision says why an update needs no new pull request.
type decision struct {
	reason   string // empty when there is work to do
	occupied bool   // it takes one of the places for open pull requests
	// open is the pull request, when only Mendwire has worked on it.
	open *proposal.Proposal
}

// decided looks at what already happened to an update.
func (w *worker) decided(ctx context.Context, plan fix.Plan) decision {
	client := w.pipeline.GitHub
	if client == nil {
		return decision{}
	}
	existing, err := proposal.Find(ctx, client, w.repository.Name, plan)
	current := false
	if err == nil {
		current, err = existing.UpToDate(ctx, client, w.repository.Name, plan)
	}
	if err != nil {
		// The publisher looks again with its own token, so this only costs time.
		w.pipeline.Log.Warn("could not read pull requests; preparing the update again", "repository", w.repository.Name, "package", plan.Name, "error", err)
		return decision{}
	}
	switch {
	case existing.Status == proposal.Edited:
		return decision{reason: "someone else has worked on the pull request", occupied: true}
	case existing.Status == proposal.Declined:
		return decision{reason: "a pull request for this version was closed"}
	case existing.Status == proposal.Merged:
		return decision{reason: "the workaround is in the project already"}
	case current:
		return decision{reason: "a pull request is open", occupied: true, open: &existing}
	}
	return decision{}
}

type testRun struct {
	status bundle.TestStatus
	output string
}

// prepare makes one update, tests it, and calls the agent when that is not
// enough.
func (w *worker) prepare(ctx context.Context, plan fix.Plan) (bundle.Fix, error) {
	result := bundle.Fix{Plan: plan, Tests: bundle.Tests{Before: bundle.TestsSkipped, After: bundle.TestsSkipped}}
	baseline, err := w.testBaseline(ctx)
	if err != nil {
		return result, err
	}
	result.Tests.Before = baseline.status

	if err := w.repo.Reset(ctx); err != nil {
		return result, err
	}
	if result.Outcome, err = w.fixer.Apply(ctx, w.repo.Dir, plan, w.before); err != nil {
		return result, err
	}
	if err := w.record(ctx, &result); err != nil {
		return result, err
	}

	memoryKey := w.repository.Name + " " + proposal.ID(plan)
	if w.pipeline.Memory.gaveUp(memoryKey) {
		return result, nil
	}
	for w.needsAgent(result) {
		again, err := w.askAgent(ctx, result)
		if err != nil {
			return result, err
		}
		result = again
	}
	if result.Agent != nil && (result.Agent.Error != "" || w.unsolved(result)) {
		w.pipeline.Memory.giveUp(memoryKey)
	}
	return result, nil
}

// record saves the current change as a patch and then tests it. The order
// matters: tests may write files that do not belong in the patch.
func (w *worker) record(ctx context.Context, result *bundle.Fix) error {
	result.Patch, result.Files = "", nil
	result.Tests.After, result.Tests.Output = bundle.TestsSkipped, ""
	if !slices.Contains([]fix.Status{fix.StatusFixed, fix.StatusPartial, fix.StatusWorkaround}, result.Outcome.Status) {
		return nil
	}
	files, err := w.repo.Changed(ctx)
	if err != nil || len(files) == 0 {
		return err
	}
	result.Files = files
	result.Patch = w.patchName(result.Plan)
	path, err := bundle.PatchPath(w.bundleDir, result.Patch)
	if err != nil {
		return err
	}
	if err := w.repo.WritePatch(ctx, path); err != nil {
		return err
	}
	run := w.test(ctx)
	result.Tests.After = run.status
	if run.status == bundle.TestsFailed {
		result.Tests.Output = run.output
	}
	return ctx.Err()
}

func (w *worker) patchName(plan fix.Plan) string {
	name := w.repository.Name + "\x00" + plan.Ecosystem + "\x00" + plan.Name
	if plan.Workaround {
		name += "\x00" + plan.Findings[0].Advisory.ID
	}
	sum := sha256.Sum256([]byte(name))
	return hex.EncodeToString(sum[:8]) + ".patch"
}

// needsAgent reports whether the agent could improve the result and may still
// run. Tests that already failed before the update are not its problem.
func (w *worker) needsAgent(result bundle.Fix) bool {
	limits := w.pipeline.Config
	if !w.agentReady() || w.agentRuns >= limits.Limits.AgentRuns {
		return false
	}
	if result.Agent != nil && (result.Agent.Error != "" || result.Agent.Attempts >= limits.Agent.Attempts) {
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
	previous := ""
	if earlier.Patch != "" {
		path, err := bundle.PatchPath(w.bundleDir, earlier.Patch)
		if err != nil {
			return earlier, err
		}
		if err := w.repo.Apply(ctx, path); err != nil {
			return earlier, err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return earlier, err
		}
		previous = string(data)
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
	outcome.Commands, outcome.Detail = earlier.Outcome.Commands, earlier.Outcome.Detail
	if outcome.Status == fix.StatusFixed {
		outcome.Detail = ""
	}
	improved := bundle.Fix{Plan: earlier.Plan, Outcome: outcome, Tests: earlier.Tests, Agent: &record}
	if err := w.record(ctx, &improved); err != nil {
		return earlier, err
	}
	if score(improved) >= score(earlier) && improved.Patch != "" {
		return improved, nil
	}
	if earlier.Patch != "" { // put the better patch back
		path, _ := bundle.PatchPath(w.bundleDir, earlier.Patch)
		if err := os.WriteFile(path, []byte(previous), 0o600); err != nil { //nolint:gosec // PatchPath checked the name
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

func (w *worker) testBaseline(ctx context.Context) (testRun, error) {
	if w.baseline == nil {
		if err := w.repo.Reset(ctx); err != nil {
			return testRun{}, err
		}
		run := w.test(ctx)
		w.baseline = &run
	}
	return *w.baseline, ctx.Err()
}

// test runs the project's test commands, stopping at the first failure.
func (w *worker) test(ctx context.Context) testRun {
	if len(w.repository.Test) == 0 {
		return testRun{status: bundle.TestsSkipped}
	}
	for _, line := range w.repository.Test {
		output, err := w.pipeline.Tools.Run(ctx, execx.Command{
			Dir: w.repo.Dir, Name: "sh", Args: []string{"-c", line}, Env: []string{"CI=true"}, Timeout: w.pipeline.Config.Limits.TestTimeout,
		})
		if err != nil {
			const maxOutput = 8000
			output = triage.Redact(output) // before cutting, which could split a key
			output = strings.ToValidUTF8(output[max(0, len(output)-maxOutput):], "")
			return testRun{bundle.TestsFailed, fmt.Sprintf("$ %s\n%s\n%v", line, strings.TrimSpace(output), err)}
		}
	}
	return testRun{status: bundle.TestsPassed}
}
