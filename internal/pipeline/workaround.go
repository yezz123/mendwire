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
	"github.com/yezz123/mendwire/internal/redact"
	"github.com/yezz123/mendwire/internal/scan"
	"github.com/yezz123/mendwire/internal/steer"
	"github.com/yezz123/mendwire/internal/triage"
)

// canWorkAround reports whether the agent may write workarounds. Without tests
// nothing could show that such a change is harmless, so then there are none.
func (w *worker) canWorkAround() bool {
	return w.pipeline.Config.Triage.Mode.Leads() && w.agentReady() && len(w.repository.Test) > 0
}

// workarounds prepares temporary changes for urgent vulnerabilities that affect
// the project and that no update resolves: there is none yet, or it failed.
func (w *worker) workarounds(ctx context.Context, answers []triage.Answer, plans []fix.Plan) (made []bundle.Fix, err error) {
	w.see(plans)
	for i, plan := range plans {
		if w.places <= 0 || w.agentRuns >= w.mostRuns {
			older, _, err := w.lookAfter(ctx, plans[i:])
			return append(made, older...), err
		}
		result, err := w.workaround(ctx, plan, triage.Find(answers, plan.Findings[0]))
		if err != nil {
			return made, err
		}
		made = append(made, result)
	}
	return made, nil
}

// workaround looks after a workaround that is settled already, or tries to make
// one.
func (w *worker) workaround(ctx context.Context, plan fix.Plan, answer *triage.Answer) (bundle.Fix, error) {
	known := w.settled(ctx, plan)
	if known.reason == "" {
		known.reason = w.rests(ctx, plan)
	}
	if _, saved := w.pipeline.Memory.work(w.memoryKey(plan), w.commit); known.reason == "" && !saved {
		if !w.affords(plan) {
			known.reason = "too little is left of this month's money for AI, so the agent did not start"
		} else if err := w.allow(ctx, steer.Workaround, plan.Name+"/"+plan.Findings[0].Advisory.ID); err != nil {
			known.reason = err.Error()
		}
	}
	if known.reason != "" {
		return w.followUp(ctx, plan, known)
	}
	result, err := w.tryWorkaround(ctx, plan, answer)
	if err != nil {
		if result, err = w.drop(ctx, result, fix.StatusFailed, err); err != nil {
			return result, err
		}
	}
	w.tried(w.memoryKey(plan), result.Agent) // an open pull request is found before this counts
	if result.Patch != "" {
		w.pipeline.Memory.keepWorkaround(w.memoryKey(plan))
		w.places--
	}
	return result, w.keep(w.memoryKey(plan), result)
}

// rests says why the agent leaves a workaround alone for now. One for a public
// repository never gets a pull request, so a later run cannot find it there.
func (w *worker) rests(ctx context.Context, plan fix.Plan) string {
	written, recent := false, false
	for _, named := range proposal.Names(plan) {
		key := w.memoryKey(named)
		written = written || w.pipeline.Memory.hasWorkaround(key)
		recent = recent || w.pipeline.Memory.gaveUp(key)
	}
	switch {
	case written && w.isPublic(ctx):
		return "the agent wrote a workaround less than 30 days ago"
	case written && recent: // GitHub refused to publish it
		return "the agent wrote a workaround less than a week ago, but it has no pull request"
	case recent:
		return "the agent worked on this less than a week ago"
	default:
		return ""
	}
}

func (w *worker) isPublic(ctx context.Context) bool {
	if w.pipeline.GitHub == nil {
		return false
	}
	found, err := w.pipeline.GitHub.Repository(ctx, w.repository.Name)
	if err != nil {
		w.pipeline.Log.Warn("could not tell whether the repository is public", "repository", w.repository.Name, "error", err)
	}
	return err == nil && !found.Private
}

// workaroundPlans returns one plan for each vulnerability, the most urgent
// first.
func workaroundPlans(found bundle.Repository, threshold model.Severity) []fix.Plan {
	failed := map[string]bool{}
	for _, item := range found.Fixes {
		if status := item.Outcome.Status; status == fix.StatusFailed || status == fix.StatusUnsupported {
			failed[item.Plan.Ecosystem+"\x00"+item.Plan.Name] = true
		}
	}
	var plans []fix.Plan
	index := map[string]int{}
	answers := found.Triage.Answers
	for _, finding := range triage.Urgent(found.Scan, answers, threshold, false) {
		component := finding.Component
		answer := triage.Find(answers, finding)
		possible := scan.HasUpdate(finding) && !failed[component.Ecosystem+"\x00"+component.Name]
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

// tryWorkaround lets the agent change the code, and keeps the change only when
// it follows the rules and the tests pass.
func (w *worker) tryWorkaround(ctx context.Context, plan fix.Plan, answer *triage.Answer) (bundle.Fix, error) {
	result := bundle.Fix{Plan: plan, Tests: bundle.Tests{Before: bundle.TestsSkipped, After: bundle.TestsSkipped}}
	tests, err := w.testBefore(ctx)
	if err != nil {
		return result, err
	}
	result.Tests.Before = tests.status
	if tests.status != bundle.TestsPassed {
		return result, errors.New("the tests fail without any change, so they could not check a workaround")
	}

	if again, holds, err := w.reuseWorkaround(ctx, result); holds || err != nil {
		return again, err
	}

	settings := w.pipeline.Config
	record := bundle.Agent{Model: settings.Agent.Model}
	result.Agent = &record
	notes, organization, private := w.facts(ctx)
	failure := ""
	for record.Attempts < settings.Agent.Attempts && w.agentRuns < w.mostRuns {
		if err := w.repo.Reset(ctx); err != nil { // tests may have left files behind
			return result, err
		}
		reply, err := w.pipeline.Agent.Workaround(ctx, agent.WorkaroundTask{
			Repository: w.repository.Name, Dir: w.repo.Dir, Closed: w.closed, Plan: plan, Answer: *answer, Failure: failure,
			Notes: notes, Organization: organization, PrivateRepository: private, Urgent: pressing(plan),
		})
		w.count(&record, reply, err)
		if err != nil {
			return result, err
		}
		if err := w.checkWorkaround(ctx, &result, reply.Summary); err != nil {
			return result, err
		}
		if result.Tests.After == bundle.TestsPassed {
			record.Changed, record.Summary = true, reply.Summary
			return result, nil
		}
		failure = result.Tests.Output
	}
	return result, errors.New("the tests fail with the workaround")
}

// reuseWorkaround takes over what the agent wrote in a run that was stopped, and
// reports whether it still holds.
func (w *worker) reuseWorkaround(ctx context.Context, result bundle.Fix) (bundle.Fix, bool, error) {
	saved, known := w.pipeline.Memory.work(w.memoryKey(result.Plan), w.commit)
	if !known {
		return result, false, nil
	}
	record := saved.again()
	result.Agent = &record
	err := w.takeOver(ctx, result.Plan, saved.Patch)
	if err == nil {
		err = w.checkWorkaround(ctx, &result, record.Summary)
	}
	if err == nil && result.Tests.After != bundle.TestsPassed {
		err = errors.New("the tests fail with it")
	}
	if err != nil {
		w.pipeline.Log.Warn("a saved workaround does not hold any more", "repository", w.repository.Name, "package", result.Plan.Name, "error", redact.Text(err.Error()))
	}
	return result, err == nil, ctx.Err()
}

// checkWorkaround looks at the change in the checkout, saves it and tests it. Reply
// is the agent's last message.
func (w *worker) checkWorkaround(ctx context.Context, result *bundle.Fix, reply string) error {
	files, err := w.repo.Changed(ctx)
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return fmt.Errorf("the agent found no safe workaround: %s", reply)
	}
	// Check before the tests run: they may install what a lock file says.
	if err := onlyCode(result.Plan, files); err != nil {
		return err
	}
	result.Outcome = fix.Outcome{Status: fix.StatusWorkaround, Remaining: result.Plan.Findings}
	if err := w.record(ctx, result); err != nil {
		return err
	}
	return w.explained(*result)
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

// explained checks that a comment in the change names the vulnerability.
func (w *worker) explained(result bundle.Fix) error {
	patch, err := os.ReadFile(w.patchFile(result.Plan))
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
