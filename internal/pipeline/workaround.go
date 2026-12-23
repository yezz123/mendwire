package pipeline

import (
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
	"github.com/yezz123/mendwire/internal/proposal"
	"github.com/yezz123/mendwire/internal/triage"
)

// workarounds prepares temporary changes for urgent vulnerabilities that affect
// the project and that no update resolves: there is none yet, or it failed.
// Without tests nothing could show that such a change is harmless, so then
// there are none.
func (w *worker) workarounds(ctx context.Context, outcome bundle.Repository, limit int) ([]bundle.Fix, error) {
	if len(w.repository.Test) == 0 {
		return nil, nil
	}
	answers := outcome.Triage.Answers
	var made []bundle.Fix
	for _, plan := range workaroundPlans(outcome, w.pipeline.Config.Threshold()) {
		if limit <= 0 || w.agentRuns >= w.pipeline.Config.Limits.AgentRuns {
			break
		}
		decided := w.decided(ctx, plan)
		key := w.repository.Name + " " + proposal.ID(plan)
		if decided.reason == "" && w.pipeline.Memory.gaveUp(key) {
			decided.reason = "the agent worked on this less than a week ago"
		}
		if decided.reason != "" {
			result, err := w.followUp(ctx, plan, decided)
			if err != nil {
				return made, err
			}
			made = append(made, result)
			if decided.occupied {
				limit--
			}
			continue
		}
		prepared, err := w.workaround(ctx, plan, triage.Find(answers, plan.Findings[0]))
		if ctx.Err() != nil {
			return made, ctx.Err()
		}
		if err != nil {
			if err := w.discard(prepared.Patch); err != nil {
				return made, err
			}
			prepared.Patch, prepared.Files = "", nil
			prepared.Outcome = fix.Outcome{Status: fix.StatusFailed, Remaining: plan.Findings, Detail: err.Error()}
		}
		if prepared.Agent != nil {
			w.pipeline.Memory.giveUp(key) // an open pull request is found before this counts
		}
		if prepared.Patch != "" {
			limit--
		}
		made = append(made, prepared)
	}
	return made, nil
}

// workaroundPlans returns one plan for each vulnerability, the most urgent
// first.
func workaroundPlans(outcome bundle.Repository, threshold model.Severity) []fix.Plan {
	failed := map[string]bool{}
	for _, item := range outcome.Fixes {
		if item.Patch == "" && item.Skipped == "" {
			failed[item.Plan.Ecosystem+"\x00"+item.Plan.Name] = true
		}
	}
	var plans []fix.Plan
	index := map[string]int{}
	answers := outcome.Triage.Answers
	for _, finding := range triage.Urgent(outcome.Scan, answers, threshold, false) {
		component := finding.Component
		answer := triage.Find(answers, finding)
		possible := finding.FixedVersion != "" && !failed[component.Ecosystem+"\x00"+component.Name]
		if possible || component.Kind != model.KindPackage || answer == nil || answer.Verdict != triage.Affected ||
			triage.Decide(finding, answer).Priority < model.SeverityHigh {
			continue
		}
		key := component.Ecosystem + "\x00" + component.Name + "\x00" + finding.Advisory.ID
		if at, known := index[key]; known {
			plans[at].Findings = append(plans[at].Findings, finding)
			continue
		}
		index[key] = len(plans)
		plans = append(plans, fix.Plan{Kind: component.Kind, Ecosystem: component.Ecosystem, Name: component.Name, Findings: []model.Finding{finding}, Workaround: true})
	}
	return plans
}

// workaround lets the agent change the code, and keeps the change only when it
// follows the rules and the tests pass.
func (w *worker) workaround(ctx context.Context, plan fix.Plan, answer *triage.Answer) (bundle.Fix, error) {
	result := bundle.Fix{Plan: plan, Tests: bundle.Tests{Before: bundle.TestsSkipped, After: bundle.TestsSkipped}}
	baseline, err := w.testBaseline(ctx)
	if err != nil {
		return result, err
	}
	result.Tests.Before = baseline.status
	if baseline.status != bundle.TestsPassed {
		return result, errors.New("the tests fail without any change, so they could not check a workaround")
	}

	limits := w.pipeline.Config
	record := bundle.Agent{Model: w.pipeline.Config.Agent.Model}
	result.Agent = &record
	failure := ""
	for record.Attempts < limits.Agent.Attempts && w.agentRuns < limits.Limits.AgentRuns {
		if err := w.repo.Reset(ctx); err != nil { // tests may have left files behind
			return result, err
		}
		w.agentRuns++
		record.Attempts++
		reply, err := w.pipeline.Agent.Workaround(ctx, agent.WorkaroundTask{Dir: w.repo.Dir, Closed: w.closed, Plan: plan, Answer: *answer, Failure: failure})
		record.CostUSD += reply.CostUSD
		record.Summary = reply.Summary
		if err != nil {
			return result, err
		}
		// Check before the tests run: they may install what a lock file says.
		files, err := w.repo.Changed(ctx)
		if err != nil {
			return result, err
		}
		if len(files) == 0 {
			return result, fmt.Errorf("the agent found no safe workaround: %s", reply.Summary)
		}
		if err := onlyCode(plan, files); err != nil {
			return result, err
		}
		result.Outcome = fix.Outcome{Status: fix.StatusWorkaround, Remaining: plan.Findings}
		if err := w.record(ctx, &result); err != nil {
			return result, err
		}
		if err := w.explained(result); err != nil {
			return result, err
		}
		if result.Tests.After == bundle.TestsPassed {
			return result, nil
		}
		failure = result.Tests.Output
	}
	return result, errors.New("the tests fail with the workaround")
}

// onlyCode refuses a workaround that touches more than the project's own code.
func onlyCode(plan fix.Plan, files []string) error {
	touched := bundle.Protected(files)
	for _, file := range files {
		declares := slices.ContainsFunc(plan.Findings, func(finding model.Finding) bool { return finding.Component.Path == file })
		if declares || triage.Declares(file) {
			touched = append(touched, file)
		}
	}
	if len(touched) > 0 {
		return fmt.Errorf("the agent changed files that a workaround must not touch: %s", strings.Join(touched, ", "))
	}
	return nil
}

// discard deletes a patch that was refused, so nobody applies it by mistake.
func (w *worker) discard(patch string) error {
	if patch == "" {
		return nil
	}
	path, err := bundle.PatchPath(w.bundleDir, patch)
	if err != nil {
		return err
	}
	return os.Remove(path)
}

// explained checks that a comment in the change names the vulnerability.
func (w *worker) explained(result bundle.Fix) error {
	path, err := bundle.PatchPath(w.bundleDir, result.Patch)
	if err != nil {
		return err
	}
	patch, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	id := result.Plan.Findings[0].Advisory.ID
	for line := range strings.Lines(string(patch)) {
		if strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++") && strings.Contains(line, id) {
			return nil
		}
	}
	return fmt.Errorf("the change has no comment that names %s, so nobody would know when to remove it", id)
}
