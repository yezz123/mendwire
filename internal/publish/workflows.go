package publish

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/gitx"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/proposal"
	"github.com/yezz123/mendwire/internal/scanner"
	"github.com/yezz123/mendwire/internal/workflow"
)

// workflowBranch holds the repairs of all workflows of a repository.
const workflowBranch = "mendwire/workflows"

// repaired is a repair and its place.
type repaired struct {
	workflow.Repair
	File string
}

// Repair opens or updates one pull request for each repository whose workflows
// can be repaired. It is the only way for a workflow into a pull request, and the
// central configuration has to allow it. The bundle only names the problems.
// Publish still refuses every change to a workflow.
func (p *Publisher) Repair(ctx context.Context, results bundle.Bundle) ([]Result, error) {
	if !p.Config.RepairsWorkflows() {
		return nil, nil
	}
	return p.eachRepository(ctx, results, func(configured config.Repository, repository bundle.Repository) []Result {
		if len(repository.Workflows.Changes) == 0 {
			return nil
		}
		result := Result{Package: "workflows", Workflows: true}
		if err := p.repair(ctx, results.StartedAt, configured, repository.Workflows.Changes, &result); err != nil {
			result.Status, result.Reason = StatusFailed, err.Error()
		}
		return []Result{result}
	})
}

// repair decides what to do about the workflows of one repository, and does it.
func (p *Publisher) repair(ctx context.Context, started time.Time, repository config.Repository, changes []bundle.WorkflowChange, result *Result) error {
	changes = slices.DeleteFunc(slices.Clone(changes), func(change bundle.WorkflowChange) bool { return !p.wants(repository, change) })
	return p.propose(ctx, started, repository, batch{
		branch: workflowBranch, changes: digest(changes), hint: " (the key also needs GitHub's permission to change workflows, see docs/setup.md)",
		make: func(ctx context.Context) (batched, error) {
			commit, base, done, err := p.repairs(ctx, repository, changes)
			return batched{
				commit: commit, base: base, title: repairTitle(done), repairs: countRepairs(done),
				describe: func(record proposal.Batch) (string, error) {
					return describeRepairs(repository.Name, commit.Parent, done, record)
				},
			}, err
		},
	}, result)
}

// wants reports whether the configuration still asks for all repairs of a file. It
// can have changed since the run.
func (p *Publisher) wants(repository config.Repository, change bundle.WorkflowChange) bool {
	var found scanner.Weaknesses
	for _, problem := range change.Problems {
		found.Found = append(found.Found, model.Weakness{Tool: scanner.Zizmor, Rule: problem.Rule, File: change.File, Line: problem.Line})
	}
	found.Exclude(p.Config.Reading(repository).Exclude)
	found.Accept(p.Config.IgnoredIn(repository.Name), time.Now())
	return len(found.Found) == len(change.Problems)
}

// repairs makes the repairs in a fresh checkout. The bundle has to agree with
// all of it: which file had which text, which problems are solved, and what the
// file is afterwards.
func (p *Publisher) repairs(ctx context.Context, repository config.Repository, changes []bundle.WorkflowChange) (commit github.Commit, base string, done []repaired, err error) {
	repo, commit, base, remove, err := p.fresh(ctx, repository)
	if err != nil {
		return commit, "", nil, err
	}
	defer remove()
	tags := &workflow.Tags{List: func(ctx context.Context, action string) (map[string]string, error) {
		token := ""
		if workflow.SameOwner(repository.Name, action) {
			token = p.Token
		}
		return gitx.RemoteRefs(ctx, p.Runner, p.CloneURL(action), token)
	}}
	var wanted []string
	for _, change := range changes {
		made, err := repairFile(ctx, repo.Dir, change, tags)
		if err != nil {
			return commit, "", nil, fmt.Errorf("%s: %w", change.File, err)
		}
		done = append(done, made...)
		wanted = append(wanted, change.File)
	}
	if slices.ContainsFunc(wanted, func(name string) bool { return !workflow.IsFile(name) }) {
		return commit, "", nil, errors.New("the repair changes other files than workflows")
	}
	if err := onlyThese(ctx, repo, wanted); err != nil {
		return commit, "", nil, err
	}
	commit.Message = repairMessage(done)
	commit.Files, commit.Deleted, err = repo.Contents(ctx, maxCommitSize)
	return commit, base, done, err
}

// repairFile makes the repairs of one workflow, if they are the same ones that
// the run has checked.
func repairFile(ctx context.Context, dir string, change bundle.WorkflowChange, tags *workflow.Tags) ([]repaired, error) {
	content, err := workflow.Read(dir, change.File)
	if err != nil {
		return nil, err
	}
	if workflow.Sum(content) != change.Before {
		return nil, errors.New("the project changed since the run, so the next run will try again")
	}
	fixed, err := workflow.Fix(ctx, content, change.Problems, tags)
	switch {
	case err != nil:
		return nil, err
	case len(fixed.Left) > 0:
		return nil, fmt.Errorf("line %d can no longer be repaired: %s", fixed.Left[0].Line, fixed.Left[0].Reason)
	case workflow.Sum(fixed.Content) != change.After:
		return nil, errors.New("the repair is not the one that the run has checked, for example because the tag of an action has moved, so the next run will try again")
	}
	var done []repaired
	for _, repair := range fixed.Done {
		done = append(done, repaired{repair, change.File})
	}
	return done, workflow.Write(dir, change.File, fixed.Content)
}

// countRepairs leaves out the lines, which every edit above them changes.
func countRepairs(done []repaired) map[string]int {
	count := map[string]int{}
	for _, repair := range done {
		count[short(repair.Rule, repair.File, repair.Action)]++
	}
	return count
}

func digest(changes []bundle.WorkflowChange) string {
	if len(changes) == 0 {
		return ""
	}
	var parts []string
	for _, change := range changes {
		parts = append(parts, change.File, change.Before, change.After)
	}
	return short(parts...)
}
