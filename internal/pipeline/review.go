package pipeline

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/agent"
	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/fix"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/gitx"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/proposal"
	"github.com/yezz123/mendwire/internal/redact"
	"github.com/yezz123/mendwire/internal/report"
	"github.com/yezz123/mendwire/internal/steer"
)

// refusal is why a change that people asked for cannot be made. They read it in the
// pull request, so it holds no output of any program.
type refusal string

func (r refusal) Error() string { return string(r) }

// answer lets the agent work on what people asked for in an open pull request, also in
// one that somebody else has worked on. It returns nil when nobody asked, or when the
// agent cannot work on it now. Then waiting says why, if somebody waits for an answer.
func (w *worker) answer(ctx context.Context, plan fix.Plan, last proposal.Proposal) (result *bundle.Fix, waiting string, err error) {
	p, record, pull := w.pipeline, last.Record, last.PullRequest
	isOpen := last.Status == proposal.Open || last.Status == proposal.Edited
	if !p.Config.AnswersReviews() || p.GitHub == nil || !isOpen || record.Head == "" { // without a record, nobody knows what has an answer
		return nil, "", nil
	}
	asks, err := proposal.Asks(ctx, p.GitHub, w.repository.Name, pull.Number, record)
	if err != nil {
		p.Log.Warn("could not read everything that people ask for in a pull request", "repository", w.repository.Name, "package", plan.Name, "error", err)
		if len(asks) == 0 {
			return nil, "", ctx.Err()
		}
	}
	if len(asks) == 0 {
		return nil, "", nil
	}
	key := w.repository.Name + " review " + pull.Head.SHA + " " + strings.Join(ids(asks), " ")
	switch {
	case record.Rounds >= p.Config.Agent.ReviewRounds:
		waiting = fmt.Sprintf("people ask for a change of the open pull request, but the agent has answered %s, so a person has to do it", report.Count(record.Rounds, "time"))
	case !w.agentReady():
		waiting = "people ask for a change of the open pull request, but the agent cannot work now"
	case w.agentRuns >= w.mostRuns:
		waiting = "people ask for a change of the open pull request, and this run may not start the agent again"
	case p.Memory.gaveUp(key):
		waiting = "people ask for a change of the open pull request, but the agent's answer never got there; ask again to get a new one"
	case !w.affords(plan):
		waiting = "people ask for a change of the open pull request, but too little is left of this month's money for AI"
	}
	if waiting != "" {
		return nil, waiting, nil
	}
	if err := p.Steer.Allow(ctx, steer.Job{Kind: steer.Review, Repository: w.repository.Name, Subject: plan.Name, MostUSD: p.Config.Agent.MaxBudgetUSD}); err != nil {
		return nil, "people ask for a change of the open pull request, but nobody has said yes to the job", ctx.Err()
	}
	made := w.review(ctx, plan, pull, asks)
	w.tried(key, made.Agent)
	if ctx.Err() != nil {
		return nil, "", ctx.Err()
	}
	if made.Agent == nil || made.Agent.Attempts == 0 { // nobody has worked on it, so the next run tries again
		made.Skipped, made.Review = "people ask for a change of the open pull request, but the agent could not start; the log says why", nil
		return &made, "", w.discard(plan)
	}
	if made.Review.Patch == "" {
		err = w.discard(plan)
	}
	return &made, "", err
}

func ids(asks []proposal.Ask) []string {
	var all []string
	for _, ask := range asks {
		all = append(all, ask.ID)
	}
	return all
}

// review does one round. Whatever goes wrong is the problem in the result, because the
// people who asked have to hear of it.
func (w *worker) review(ctx context.Context, plan fix.Plan, pull github.PullRequest, asks []proposal.Ask) bundle.Fix {
	result := bundle.Fix{
		Plan: plan, Skipped: "the agent answered what people asked for in the open pull request",
		Tests:  bundle.Tests{Before: bundle.TestsSkipped, After: bundle.TestsSkipped},
		Review: &bundle.Review{Commit: pull.Head.SHA, Asks: ids(asks)},
	}
	if err := w.changeAsAsked(ctx, pull, asks, &result); err != nil {
		result.Review.Patch, result.Review.Answer = "", "" // which would describe a change that is not there
		result.Review.Problem = "the agent did not get to an end; the results of the run say why"
		if errors.Is(err, steer.ErrStopped) {
			result.Review.Problem = "a person stopped the agent before it was done"
		}
		if reason, ok := errors.AsType[refusal](err); ok {
			result.Review.Problem = report.Shorten(redact.Text(reason.Error()), bundle.MaxAnswer)
		}
		if result.Agent != nil {
			result.Agent.Changed, result.Agent.Error = false, redact.Text(err.Error())
		}
		w.pipeline.Log.Warn("the agent could not do what people asked for", "repository", w.repository.Name, "package", plan.Name, "error", err)
	}
	return result
}

// changeAsAsked works in a checkout of the pull request, and keeps the change of the
// agent only when it passes the same checks as every update.
func (w *worker) changeAsAsked(ctx context.Context, pull github.PullRequest, asks []proposal.Ask, result *bundle.Fix) error {
	p, plan := w.pipeline, result.Plan
	// A new folder: code of the project has run in the other one, and Git gets a token.
	dir, err := os.MkdirTemp(filepath.Dir(w.repo.Dir), "review-")
	if err != nil {
		return err
	}
	defer p.remove(dir)
	at, err := w.inPullRequest(ctx, pull, dir)
	if err != nil {
		return err
	}
	before, err := at.fixer.Verify(ctx, dir, plan, w.before)
	if err != nil {
		return err
	}
	tests, err := at.testBefore(ctx)
	if err != nil {
		return err
	}
	result.Tests.Before = tests.status
	if err := at.repo.Reset(ctx); err != nil {
		return err
	}
	change, leftOut, err := at.changeOf(ctx, pull)
	if err != nil {
		return err
	}

	record := bundle.Agent{Model: p.Config.Agent.Model}
	result.Agent = &record
	notes, organization, private := w.facts(ctx)
	reply, err := p.Agent.Review(ctx, agent.ReviewTask{
		Repository: w.repository.Name, Dir: dir, Closed: at.closed, Plan: plan, Asks: asks, Change: change, LeftOut: leftOut, Failure: tests.output,
		Notes: notes, Organization: organization, PrivateRepository: private, Urgent: pressing(plan),
	})
	w.count(&record, reply, err)
	if err != nil {
		return err
	}
	result.Review.Answer = report.Shorten(strings.TrimSpace(reply.Summary), bundle.MaxAnswer)
	files, err := at.repo.Changed(ctx)
	if err != nil || len(files) == 0 {
		return err
	}
	if err := at.keepsUpdate(ctx, plan, before, files); err != nil {
		return err
	}
	return at.saveReview(ctx, result)
}

// inPullRequest returns a worker for the newest commit of a pull request.
func (w *worker) inPullRequest(ctx context.Context, pull github.PullRequest, dir string) (*worker, error) {
	p := w.pipeline
	token, err := p.token(ctx, w.repository.Name)
	if err != nil {
		return nil, err
	}
	at := *w
	at.testsBefore = nil
	if at.repo, err = gitx.CloneAt(ctx, p.Runner, p.CloneURL(w.repository.Name), pull.Head.SHA, token, dir); err != nil {
		return nil, err
	}
	secrets, err := p.secretFiles(ctx, w.repository, dir)
	at.closed = slices.Concat(w.closed, secrets)
	return &at, err
}

// secretFiles returns the files of a checkout that the agent must not see.
func (p *Pipeline) secretFiles(ctx context.Context, repository config.Repository, dir string) ([]string, error) {
	if p.Scanner == nil || !p.Config.Scanners.Gitleaks {
		return nil, nil
	}
	only := *p.Scanner
	only.Config = config.Scanners{Gitleaks: true}
	_, closed, waits := (&Pipeline{Config: p.Config, Scanner: &only}).weaknesses(ctx, repository, dir)
	return closed, waits
}

const (
	maxPatches    = 60_000 // characters of all patches together
	maxFileChange = 12_000
)

// changeOf returns what a pull request changes, and the files whose patch is left out:
// those with secrets, and those that would be too much to read, such as lockfiles.
func (w *worker) changeOf(ctx context.Context, pull github.PullRequest) (change []github.ChangedFile, leftOut []string, err error) {
	files, err := w.pipeline.GitHub.ChangedFiles(ctx, w.repository.Name, pull.Number)
	size := 0
	for _, file := range files {
		file.Patch = redact.Text(file.Patch)
		if file.Patch == "" || len(file.Patch) > maxFileChange || size+len(file.Patch) > maxPatches || slices.Contains(w.closed, file.Name) {
			leftOut = append(leftOut, file.Name)
			continue
		}
		size += len(file.Patch)
		change = append(change, file)
	}
	return change, leftOut, err
}

// keepsUpdate checks what the agent left in the checkout of a pull request. A wish of a
// person gives no rights, so the change has to keep to the same rules as every other
// one, and must not bring a vulnerability back. Before is what the pull request does
// without the change.
func (w *worker) keepsUpdate(ctx context.Context, plan fix.Plan, before fix.Outcome, files []string) error {
	if touched := bundle.Protected(files); len(touched) > 0 {
		return refusal("the change touches files that only a person may change: " + report.Shorten(strings.Join(touched, ", "), 300))
	}
	if plan.Workaround && onlyCode(plan, files) != nil {
		return refusal("a temporary workaround may only change the project's own code")
	}
	if err := w.fixer.Sync(ctx, w.repo.Dir, plan); err != nil {
		return errors.Join(refusal("the dependencies could not be locked again after the change"), err)
	}
	after, err := w.fixer.Verify(ctx, w.repo.Dir, plan, w.before)
	if err != nil {
		return err
	}
	if worse := more(before.Remaining, after.Remaining); len(worse) > 0 {
		return refusal("with the change, the project would be vulnerable again: " + places(worse))
	}
	if worse := more(before.Introduced, after.Introduced); len(worse) > 0 {
		return refusal("the change would bring in other known vulnerabilities: " + places(worse))
	}
	return nil
}

// more returns the findings that were not there before.
func more(before, after []model.Finding) []model.Finding {
	type place struct{ name, path, advisory string }
	of := func(finding model.Finding) place {
		return place{finding.Component.Name, finding.Component.Path, finding.Advisory.ID}
	}
	known := map[place]bool{}
	for _, finding := range before {
		known[of(finding)] = true
	}
	return slices.DeleteFunc(slices.Clone(after), func(finding model.Finding) bool { return known[of(finding)] })
}

func places(findings []model.Finding) string {
	var all []string
	for _, finding := range findings {
		all = append(all, fmt.Sprintf("%s has %s in %s", finding.Component, finding.Advisory.ID, finding.Component.Path))
	}
	return report.Some(all, 5)
}

// saveReview saves the change as a patch on top of the pull request, and then tests it.
func (w *worker) saveReview(ctx context.Context, result *bundle.Fix) error {
	files, err := w.repo.Changed(ctx)
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return refusal("nothing was left of the change after the dependencies were locked again")
	}
	if touched := bundle.Protected(files); len(touched) > 0 { // a package manager can have changed more
		return refusal("the change touches files that only a person may change: " + report.Shorten(strings.Join(touched, ", "), 300))
	}
	if err := w.repo.WritePatch(ctx, w.patchFile(result.Plan)); err != nil {
		return err
	}
	name := bundle.PatchName(w.repository.Name, result.Plan)
	if err := bundle.CheckPatch(w.bundleDir, name); err != nil {
		return fmt.Errorf("the change cannot be proposed: %w", err)
	}
	if err := w.repo.Commit(ctx, "Answer a review"); err != nil {
		return err
	}
	run := w.test(ctx)
	result.Tests.After = run.status
	if run.status == bundle.TestsFailed {
		result.Tests.Output = run.output
	}
	if result.Tests.Broken() {
		return refusal("the tests of the project fail with the change")
	}
	result.Review.Patch, result.Agent.Changed, result.Agent.Summary = name, true, result.Review.Answer
	return ctx.Err()
}
