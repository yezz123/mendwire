package pipeline

import (
	"context"
	"fmt"
	"maps"
	"slices"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/gitx"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/scanner"
	"github.com/yezz123/mendwire/internal/workflow"
)

// workflows finds out which unsafe workflows Mendwire can repair, if the
// configuration allows that. It tries each repair in the checkout and asks zizmor
// again, and then takes everything back. No code of the project has run yet.
func (p *Pipeline) workflows(ctx context.Context, repository config.Repository, repo *gitx.Repo, found scanner.Weaknesses) (bundle.Workflows, error) {
	var result bundle.Workflows
	if !p.Config.RepairsWorkflows() || !slices.Contains(found.Checked, scanner.Zizmor) {
		return result, nil
	}
	wanted := map[string][]workflow.Problem{}
	for _, weakness := range found.Found {
		if weakness.Tool == scanner.Zizmor && weakness.Severity >= p.Config.Threshold() {
			wanted[weakness.File] = append(wanted[weakness.File], workflow.Problem{Rule: weakness.Rule, Line: weakness.Line})
		}
	}
	tags := &workflow.Tags{List: func(ctx context.Context, action string) (map[string]string, error) {
		return p.references(ctx, repository, action)
	}}
	for _, file := range slices.Sorted(maps.Keys(wanted)) {
		if !workflow.IsFile(file) { // zizmor also looks at actions and at the settings of Dependabot
			result.Left = append(result.Left, leave(file, wanted[file], "there is no repair for this file")...)
			continue
		}
		change, left, err := repair(ctx, repo.Dir, file, wanted[file], tags)
		if ctx.Err() != nil {
			return bundle.Workflows{}, ctx.Err()
		}
		if err != nil {
			left = leave(file, wanted[file], err.Error())
		}
		result.Left = append(result.Left, left...)
		if err == nil && change.Before != change.After {
			result.Changes = append(result.Changes, change)
		}
	}
	var repaired []string
	for _, change := range result.Changes {
		repaired = append(repaired, change.File)
	}
	var after []model.Weakness
	var err error
	if len(repaired) > 0 {
		after, err = p.Scanner.Workflows(ctx, repo.Dir, repaired)
	}
	if failed := repo.Reset(ctx); failed != nil {
		return bundle.Workflows{}, fmt.Errorf("the repairs of the workflows could not be taken back: %w", failed)
	}
	before := slices.Clone(found.Found)
	for _, accepted := range found.Accepted {
		before = append(before, accepted.Weakness)
	}
	result.Changes = slices.DeleteFunc(result.Changes, func(change bundle.WorkflowChange) bool {
		reason := compare(change, before, after)
		if err != nil {
			reason = "the repair could not be checked: " + err.Error()
		}
		if reason != "" {
			result.Left = append(result.Left, leave(change.File, change.Problems, reason)...)
		}
		return reason != ""
	})
	return result, nil
}

// references lists the tags of an action. An action of another owner is public,
// or nothing that this project should tell about.
func (p *Pipeline) references(ctx context.Context, repository config.Repository, action string) (map[string]string, error) {
	token := ""
	if workflow.SameOwner(repository.Name, action) {
		var err error
		if token, err = p.token(ctx, action); err != nil {
			return nil, err
		}
	}
	return gitx.RemoteRefs(ctx, p.Runner, p.CloneURL(action), token)
}

// repair changes one workflow in the checkout, as far as that is possible.
func repair(ctx context.Context, dir, file string, problems []workflow.Problem, tags *workflow.Tags) (bundle.WorkflowChange, []bundle.WorkflowLeft, error) {
	before, err := workflow.Read(dir, file)
	if err != nil {
		return bundle.WorkflowChange{}, nil, err
	}
	fixed, err := workflow.Fix(ctx, before, problems, tags)
	if err != nil {
		return bundle.WorkflowChange{}, nil, err
	}
	var left []bundle.WorkflowLeft
	for _, item := range fixed.Left {
		left = append(left, bundle.WorkflowLeft{Problem: item.Problem, File: file, Reason: item.Reason})
	}
	change := bundle.WorkflowChange{File: file, Problems: fixed.Solved, Before: workflow.Sum(before), After: workflow.Sum(fixed.Content)}
	if change.Before == change.After {
		return change, left, nil
	}
	return change, left, workflow.Write(dir, file, fixed.Content)
}

func leave(file string, problems []workflow.Problem, reason string) []bundle.WorkflowLeft {
	var left []bundle.WorkflowLeft
	for _, problem := range problems {
		left = append(left, bundle.WorkflowLeft{Problem: problem, File: file, Reason: reason})
	}
	return left
}

// compare says what is wrong with a repair, from what zizmor finds before and
// after it. Lines move, so it counts the problems of each kind.
func compare(change bundle.WorkflowChange, before, after []model.Weakness) string {
	count := func(found []model.Weakness) map[string]int {
		kinds := map[string]int{}
		for _, weakness := range found {
			if weakness.Tool == scanner.Zizmor && weakness.File == change.File {
				kinds[weakness.Rule]++
			}
		}
		return kinds
	}
	allowed, found := count(before), count(after)
	for _, problem := range change.Problems {
		allowed[problem.Rule]--
	}
	for _, rule := range slices.Sorted(maps.Keys(found)) {
		switch repaired := slices.ContainsFunc(change.Problems, func(p workflow.Problem) bool { return p.Rule == rule }); {
		case found[rule] <= allowed[rule]:
		case repaired:
			return "zizmor still finds the problem after the repair"
		default:
			return "zizmor finds something new after the repair: " + rule
		}
	}
	return ""
}
