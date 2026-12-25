package pipeline

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/fix"
	"github.com/yezz123/mendwire/internal/gitx"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/plan"
	"github.com/yezz123/mendwire/internal/scanner"
	"github.com/yezz123/mendwire/internal/triage"
)

// visit is the work on one repository. Its steps come one after the other,
// because they share a checkout.
type visit struct {
	pipeline       *Pipeline
	repository     config.Repository
	dir, bundleDir string

	scanned bool // whether found has the scan already, so that nothing is cloned

	found bundle.Repository
	err   error // why it gets no updates, or why it could not be checked
	took  time.Duration

	repo   *gitx.Repo
	check  checker
	closed []string // files that the agent must not see
	waits  error    // why no agent may start
	worker *worker  // makes the updates; nil until survey has read everything

	// These are for a run with a plan.
	surveyed bool                 // whether everything that needs no agent is done
	broken   bool                 // whether a job failed, so that the others cannot go on
	parts    map[string]plan.Part // of the packages
	files    map[string]plan.Part // of the files with possible mistakes
}

// do takes one step, and keeps a crash of it to this project.
func (v *visit) do(step func() error) error {
	started := time.Now()
	err := v.pipeline.survive(v.repository.Name, step)
	v.err = cmp.Or(v.err, err)
	v.took += time.Since(started)
	return err
}

// all does the whole work in the usual order.
func (v *visit) all(ctx context.Context) error {
	if err := v.survey(ctx); err != nil {
		return err
	}
	v.ask(ctx, nil, nil)
	v.judge(ctx, nil, nil)
	v.explore(ctx, nil)
	if changes, err := v.changes(); !changes {
		return err
	}
	v.prepare()
	if err := v.update(ctx, nil); err != nil {
		return err
	}
	if err := v.workaround(ctx, nil); err != nil {
		return err
	}
	return v.repair(ctx)
}

// look answers what a person asked, and changes nothing.
func (v *visit) look(ctx context.Context, text string, covers func(model.Finding) bool) (err error) {
	p := v.pipeline
	if _, v.found, _, err = p.checkout(ctx, v.repository, v.dir); err != nil {
		return err
	}
	_, closed, err := p.weaknesses(ctx, v.repository, v.dir)
	if err != nil {
		return err
	}
	request := p.question(v.repository, v.dir, v.found.Scan, closed)
	request.Findings = slices.DeleteFunc(slices.Clone(request.Findings), func(finding model.Finding) bool { return !covers(finding) })
	request.Asked, request.Report = true, text
	v.found.Triage, err = p.Triager.Run(ctx, request)
	return err
}

// survey reads the project with everything that needs no agent.
func (v *visit) survey(ctx context.Context) (err error) {
	if v.scanned {
		return nil
	}
	p := v.pipeline
	if v.repo, v.found, v.check, err = p.checkout(ctx, v.repository, v.dir); err != nil {
		return err
	}
	v.found.Weaknesses, v.closed, v.waits = p.weaknesses(ctx, v.repository, v.dir)
	if v.found.Workflows, err = p.workflows(ctx, v.repository, v.repo, v.found.Weaknesses); err != nil {
		return err
	}
	if v.found.Secrets, err = p.secrets(ctx, v.repository, v.repo); err != nil {
		return err
	}
	p.addOldSecrets(ctx, v.repository, &v.found, v.dir+"-history")
	if p.Explorer != nil { // until somebody has looked
		v.found.Access = &triage.Explored{Unread: []string{"."}}
	}
	if p.Triager != nil && v.waits != nil {
		v.found.Triage.Problems = append(v.found.Triage.Problems, v.waits.Error())
	}
	return nil
}

// ask finds out which vulnerabilities affect the project, or which of those that
// only covers. Without a budget, it can use the money of the whole run.
func (v *visit) ask(ctx context.Context, budget *triage.Budget, only func(model.Finding) bool) {
	if v.pipeline.Triager == nil || v.waits != nil || !v.found.Scan.Complete() {
		return
	}
	triager := *v.pipeline.Triager
	triager.Budget = cmp.Or(budget, triager.Budget)
	request := v.pipeline.question(v.repository, v.dir, v.found.Scan, v.closed)
	request.Only = only
	result, err := triager.Run(ctx, request)
	if err != nil { // the findings are still good without answers
		result.Problems = append(result.Problems, err.Error())
	}
	v.found.Triage = v.found.Triage.With(result)
}

// judge finds out which mistakes in the code are real.
func (v *visit) judge(ctx context.Context, budget *triage.Budget, only func(model.Weakness) bool) {
	if v.pipeline.Judge == nil || v.waits != nil {
		return
	}
	judge := *v.pipeline.Judge
	judge.Budget = cmp.Or(budget, judge.Budget)
	result, err := judge.Run(ctx, triage.CodeRequest{
		Repository: v.repository.Name, Dir: v.dir, Found: v.found.Weaknesses.InCode(), Closed: v.closed,
		Notes: v.repository.Facts, Organization: v.pipeline.Config.Organization.Facts, Only: only,
	})
	if err != nil {
		result.Problems = append(result.Problems, err.Error())
	}
	v.found.Judged = v.found.Judged.With(result)
}

// explore looks for missing access checks, and adds the ones that two agents agree on
// to the problems in the project's own files. When something was not looked at, the check
// does not count as done, or a mistake from an earlier run would seem to be solved.
func (v *visit) explore(ctx context.Context, budget *triage.Budget) {
	p := v.pipeline
	if p.Explorer == nil || v.waits != nil { // the problems name the reason
		return
	}
	explorer := p.Explorer.With(cmp.Or(budget, p.Explorer.Judge.Budget))
	explored, err := explorer.Run(ctx, Exploration(p.Config, v.repository, triage.ExploreRequest{
		Repository: v.repository.Name, Dir: v.dir, Closed: v.closed, Notes: v.repository.Facts, Organization: p.Config.Organization.Facts,
	}))
	if err != nil {
		explored.Problems = append(explored.Problems, err.Error())
	}
	v.found.Access = &explored
	v.found.Weaknesses.Found = append(slices.Clone(v.found.Weaknesses.Found), explored.Mistakes()...)
	slices.SortStableFunc(v.found.Weaknesses.Found, model.CompareWeaknesses)
	if err == nil && explored.Complete() {
		v.found.Weaknesses.Checked = append(slices.Clone(v.found.Weaknesses.Checked), scanner.Access)
	}
}

// changes reports whether the project gets updates. It is an error when it should,
// but nobody knows all that it uses.
func (v *visit) changes() (bool, error) {
	if v.pipeline.Config.Mode == config.ModeReport {
		return false, nil
	}
	if !v.found.Scan.Complete() {
		return false, fmt.Errorf("the scan is incomplete, so no updates were made: %s", strings.Join(v.found.Scan.Problems, "; "))
	}
	return true, nil
}

// prepare gets the checkout ready for changes.
func (v *visit) prepare() {
	p := v.pipeline
	v.worker = &worker{
		pipeline: p, repository: v.repository, repo: v.repo, before: v.found.Scan, commit: v.found.Commit, bundleDir: v.bundleDir, closed: v.closed, agentWaits: v.waits != nil,
		fixer:  &fix.Fixer{Runner: p.Runner, Images: p.Images, Scan: v.check},
		places: p.Config.Limits.PullRequests, mostRuns: p.Config.Limits.AgentRuns,
	}
}

// plans returns the updates that nobody has looked at in this run, the most
// urgent first.
func (v *visit) plans() []fix.Plan {
	plans := fix.Plans(slices.DeleteFunc(urgent(v.pipeline.Config, v.found, true), inProtectedFile))
	return slices.DeleteFunc(plans, v.worker.seen)
}

// update makes the updates that only covers, or all of them.
func (v *visit) update(ctx context.Context, only func(fix.Plan) bool) error {
	v.worker.answers = v.found.Triage.Answers
	made, postponed, err := v.worker.updates(ctx, covered(v.plans(), only))
	v.found.Fixes, v.found.Postponed = append(v.found.Fixes, made...), v.found.Postponed+postponed
	return err
}

// workaround writes workarounds for what no update resolves.
func (v *visit) workaround(ctx context.Context, only func(fix.Plan) bool) error {
	made, err := v.worker.workarounds(ctx, v.found.Triage.Answers, covered(v.gaps(), only))
	v.found.Fixes = append(v.found.Fixes, made...)
	return err
}

// gaps returns the vulnerabilities that need a workaround, and that nobody has
// looked at in this run.
func (v *visit) gaps() []fix.Plan {
	if !v.worker.canWorkAround() {
		return nil
	}
	return slices.DeleteFunc(workaroundPlans(v.found, v.pipeline.Config.Threshold()), v.worker.seen)
}

// repair repairs the mistakes in the project's own code that are real.
func (v *visit) repair(ctx context.Context) (err error) {
	v.found.CodeRepairs, err = v.worker.repairCode(ctx, v.found)
	return err
}

// covered returns the plans that only covers.
func covered(plans []fix.Plan, only func(fix.Plan) bool) []fix.Plan {
	return slices.DeleteFunc(plans, func(plan fix.Plan) bool { return only != nil && !only(plan) })
}

// finish ends the work on a project and deletes its checkout.
func (v *visit) finish(stopped bool) bundle.Repository {
	p, found := v.pipeline, v.found
	if stopped {
		v.err = errors.New("the run was stopped before this repository was finished")
	} else {
		p.remove(v.dir) // all of them together can fill the disk
	}
	p.save()
	if v.err != nil {
		found.Error = v.err.Error()
	}
	found.Name, found.Seconds = v.repository.Name, v.took.Seconds()
	p.Log.Info("checked", "repository", found.Name, "findings", len(found.Scan.Findings),
		"updates", len(found.Fixes), "seconds", int(found.Seconds), "error", found.Error)
	if p.Checked != nil {
		p.Checked(found)
	}
	return found
}
