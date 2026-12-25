package pipeline

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/fix"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/plan"
	"github.com/yezz123/mendwire/internal/triage"
)

// step is a job in the plan of a run.
type step struct {
	plan.Step
	visit    *visit
	waiting  int            // how much there is to do, as far as anybody knows
	findings []plan.Finding // the most urgent of it
	free     bool           // whether it can use all the money that is left
	unpaid   bool           // whether the lead wants no work by the agent in it
	asked    bool           // whether the lead wants to look at the plan again after it

	started, ended bool
	turn           int // the first step that starts has 1
}

// waits reports whether the step still has to start.
func (s *step) waits() bool { return !s.started && s.State != plan.LeftOut }

// rank puts the steps in the order in which they started. Those that did not start
// follow, and the ones that were left out come last.
func (s *step) rank() int {
	switch {
	case s.started:
		return s.turn
	case s.State != plan.LeftOut:
		return math.MaxInt - 1
	}
	return math.MaxInt
}

// begin checks a project, and recalls what the agent said in earlier runs.
func (v *visit) begin(ctx context.Context) error {
	if err := v.survey(ctx); err != nil {
		return err
	}
	v.ask(ctx, nil, func(model.Finding) bool { return false })
	v.judge(ctx, nil, func(model.Weakness) bool { return false })
	changes, err := v.changes()
	if changes {
		v.prepare()
	}
	v.surveyed = ctx.Err() == nil
	v.split()
	return err
}

func packageOf(ecosystem, name string) string { return ecosystem + "\x00" + name }

func partOf(severity model.Severity) plan.Part {
	if severity == model.SeverityUnknown || severity >= model.SeverityHigh {
		return plan.Serious
	}
	return plan.Rest
}

// split decides which part of the work each package and each file belongs to. All
// questions about a package stay together, and so do those about a file.
func (v *visit) split() {
	v.parts, v.files = map[string]plan.Part{}, map[string]plan.Part{}
	for _, outcome := range v.open("") {
		name := packageOf(outcome.Ecosystem, outcome.Package)
		if finding := v.findingOf(outcome); finding != nil && v.parts[name] != plan.Serious {
			v.parts[name] = partOf(finding.Advisory.Severity)
		}
	}
	for _, finding := range v.found.Scan.Findings {
		if triage.Attacked(finding) {
			v.parts[packageOf(finding.Component.Ecosystem, finding.Component.Name)] = plan.Attacked
		}
	}
	for _, place := range v.found.Judged.Open {
		if v.files[place.File] != plan.Serious {
			v.files[place.File] = partOf(place.Severity)
		}
	}
}

// open lists the questions of a part that nobody has asked yet. Without a part, it
// lists all of them.
func (v *visit) open(part plan.Part) []triage.Outcome {
	return slices.DeleteFunc(slices.Clone(v.found.Triage.Outcomes), func(outcome triage.Outcome) bool {
		return outcome.State != triage.NotAsked || outcome.Problem != "" || part != "" && v.parts[packageOf(outcome.Ecosystem, outcome.Package)] != part
	})
}

func (v *visit) findingOf(outcome triage.Outcome) *model.Finding {
	for i, finding := range v.found.Scan.Findings {
		if finding.Advisory.ID == outcome.Vulnerability && finding.Component.Name == outcome.Package && finding.Component.Ecosystem == outcome.Ecosystem {
			return &v.found.Scan.Findings[i]
		}
	}
	return nil
}

// attacked reports whether attackers use a vulnerability in the package of an update.
func (v *visit) attacked(update fix.Plan) bool {
	return v.parts[packageOf(update.Ecosystem, update.Name)] == plan.Attacked
}

func (v *visit) others(update fix.Plan) bool { return !v.attacked(update) }

// steps lists the jobs in a project, in the usual order. What attackers already use
// comes first.
func (v *visit) steps() []*step {
	if !v.surveyed {
		return nil
	}
	var steps []*step
	add := func(kind plan.Kind, part plan.Part, waiting int, findings []plan.Finding) {
		by := plan.ByUsual
		if part == plan.Attacked {
			by = plan.ByRule
		}
		steps = append(steps, &step{
			Repository: v.repository.Name, Kind: kind, Part: part, By: by,
			visit: v, waiting: waiting, findings: findings, free: true,
		})
	}
	questions := func(part plan.Part) {
		if open := v.open(part); len(open) > 0 {
			add(plan.Questions, part, len(open), v.describe(open))
		}
	}
	changes := func(part plan.Part) {
		if v.worker == nil {
			return
		}
		// An answer can make an update urgent, and an update that fails can leave a
		// gap. So both can get something to do later.
		open := part != "" || v.pipeline.Config.Triage.Mode.Leads() && len(v.open("")) > len(v.open(plan.Attacked))
		updates, gaps := v.left(part)
		if updates.waiting > 0 || open {
			add(plan.Updates, part, updates.waiting, updates.findings)
		}
		if v.worker.canWorkAround() && (gaps.waiting > 0 || updates.waiting > 0 || open) {
			add(plan.Workarounds, part, gaps.waiting, gaps.findings)
		}
	}
	questions(plan.Attacked)
	if slices.Contains(slices.Collect(maps.Values(v.parts)), plan.Attacked) {
		changes(plan.Attacked)
	}
	questions(plan.Serious)
	questions(plan.Rest)
	for _, part := range []plan.Part{plan.Serious, plan.Rest} {
		places := slices.DeleteFunc(slices.Clone(v.found.Judged.Open), func(found model.Weakness) bool { return v.files[found.File] != part })
		if len(places) > 0 {
			add(plan.Code, part, len(places), describePlaces(places))
		}
	}
	if v.pipeline.Explorer != nil && v.waits == nil {
		add(plan.Access, "", 1, nil)
	}
	changes("")
	// An answer about the code can call one more mistake real.
	if repairs := v.repairs(); repairs.waiting > 0 || v.repairsCode() && len(v.found.Judged.Open) > 0 {
		add(plan.Repairs, "", repairs.waiting, repairs.findings)
	}
	return steps
}

// load is how much work of one kind is left in a project, and the most urgent of it.
type load struct {
	waiting  int
	findings []plan.Finding
}

// outlook is what a project still needs after a job.
type outlook struct {
	updates, workarounds, repairs load

	runs int // how often the agent has started
}

func (v *visit) outlook() outlook {
	if v.worker == nil {
		return outlook{}
	}
	updates, workarounds := v.left("")
	return outlook{updates: updates, workarounds: workarounds, repairs: v.repairs(), runs: v.worker.agentRuns}
}

func (v *visit) repairsCode() bool { return v.worker != nil && v.worker.repairsCode() }

// repairs returns the mistakes in the project's own code that wait for a repair.
func (v *visit) repairs() load {
	if !v.repairsCode() {
		return load{}
	}
	var places []model.Weakness
	for _, repair := range realMistakes(v.found, v.pipeline.Config.Threshold()) {
		places = append(places, repair.Weaknesses()[0])
	}
	return load{len(places), describePlaces(places)}
}

// mine returns what belongs to a part of the updates.
func (v *visit) mine(part plan.Part) func(fix.Plan) bool {
	if part == plan.Attacked {
		return v.attacked
	}
	return v.others
}

func (v *visit) left(part plan.Part) (updates, workarounds load) {
	plans, gaps := covered(v.plans(), v.mine(part)), covered(v.gaps(), v.mine(part))
	return load{len(plans), v.describePlans(plans)}, load{len(gaps), v.describePlans(gaps)}
}

// take does the work of a step, and writes down what came of it.
func (v *visit) take(ctx context.Context, s *step) error {
	if v.broken {
		return errors.New("an earlier job in this repository failed")
	}
	v.broken = true // until it is known that nothing went wrong
	before := v.found
	asked := v.open(s.Part)
	budget := func() *triage.Budget {
		if s.free {
			return nil
		}
		if s.Kind == plan.Access {
			return v.pipeline.Explorer.Judge.Budget.Share(s.LimitUSD)
		}
		return v.pipeline.Triager.Budget.Share(s.LimitUSD)
	}
	if s.Kind.Changes() {
		v.worker.mostRuns = v.runs(s)
	}
	var err error
	switch s.Kind {
	case plan.Questions:
		v.ask(ctx, budget(), func(found model.Finding) bool {
			return v.parts[packageOf(found.Component.Ecosystem, found.Component.Name)] == s.Part
		})
		s.CostUSD = v.found.Triage.CostUSD - before.Triage.CostUSD
		s.Result = v.answers(asked)
	case plan.Code:
		v.judge(ctx, budget(), func(found model.Weakness) bool { return v.files[found.File] == s.Part })
		s.CostUSD = v.found.Judged.CostUSD - before.Judged.CostUSD
		s.Result = v.judgements(before.Judged.Open, s.Part)
	case plan.Access:
		v.explore(ctx, budget())
		s.CostUSD, s.Result = v.found.Access.CostUSD, explorationOf(*v.found.Access)
	case plan.Updates, plan.Workarounds:
		if s.Kind == plan.Updates {
			err = v.update(ctx, v.mine(s.Part))
		} else {
			err = v.workaround(ctx, v.mine(s.Part))
		}
		made := v.found.Fixes[len(before.Fixes):]
		s.CostUSD = bundle.CostOf(made)
		s.Result = changesOf(made, v.found.Postponed-before.Postponed)
	case plan.Repairs:
		err = v.repair(ctx)
		s.CostUSD, s.Result = repairsOf(v.found.CodeRepairs)
	}
	v.broken = err != nil
	return err
}

// runs returns how often the agent may have started when a step ends.
func (v *visit) runs(s *step) int {
	most := v.pipeline.Config.Limits.AgentRuns
	switch {
	case s.unpaid || s.LimitUSD == 0 && !s.free:
		return min(v.worker.agentRuns, most)
	case s.free:
		return most
	}
	return min(most, v.worker.agentRuns+int(math.Round(s.LimitUSD/v.pipeline.Config.Agent.MaxBudgetUSD)))
}

// counts writes how many there are of each kind, and leaves out those that are not
// there.
func counts(names []string, found map[string]int) string {
	var parts []string
	for _, name := range names {
		if found[name] > 0 {
			parts = append(parts, fmt.Sprintf("%s: %d", name, found[name]))
		}
	}
	return strings.Join(parts, ", ")
}

func (v *visit) answers(asked []triage.Outcome) string {
	found := map[string]int{}
	for _, outcome := range asked {
		said := "no answer"
		if finding := v.findingOf(outcome); finding != nil {
			if answer := triage.Find(v.found.Triage.Answers, *finding); answer != nil {
				said = string(answer.Verdict)
			}
		}
		found[said]++
	}
	return counts([]string{string(triage.Affected), string(triage.NotAffected), string(triage.NotSure), "no answer"}, found)
}

func (v *visit) judgements(asked []model.Weakness, part plan.Part) string {
	found := map[string]int{}
	for _, place := range asked {
		if v.files[place.File] != part {
			continue
		}
		said := "no answer"
		if judgement := v.found.Judged.About(place); judgement != nil {
			said = string(judgement.Verdict)
		}
		found[said]++
	}
	return counts([]string{string(triage.Real), string(triage.Harmless), string(triage.Unclear), "no answer"}, found)
}

func explorationOf(explored triage.Explored) string {
	found := map[string]int{"places that nobody looked at": len(explored.Waiting()), "files or folders that nobody read": len(explored.Unread)}
	for _, entry := range explored.Entries {
		if judgement := explored.Of(entry); judgement != nil {
			found[map[triage.CodeVerdict]string{triage.Real: "missing checks", triage.Harmless: "fine", triage.Unclear: "not sure"}[judgement.Verdict]]++
		}
	}
	return cmp.Or(counts([]string{"missing checks", "fine", "not sure", "places that nobody looked at", "files or folders that nobody read"}, found), "no place where data comes in")
}

func changesOf(made []bundle.Fix, postponed int) string {
	found := map[string]int{"for a later run": postponed}
	for _, item := range made {
		switch {
		case item.Patch != "":
			found["ready"]++
			if item.Agent != nil && item.Agent.Changed && !item.Plan.Workaround {
				found["with changes by the agent"]++
			}
		case item.Review != nil && item.Review.Problem == "":
			found["answers to reviews"]++
		case item.Skipped != "" && item.Review == nil:
			found["known already"]++
		default:
			found["without a result"]++
		}
	}
	return counts([]string{"ready", "with changes by the agent", "answers to reviews", "known already", "without a result", "for a later run"}, found)
}

func repairsOf(made []bundle.CodeRepair) (cost float64, result string) {
	found := map[string]int{}
	for _, repair := range made {
		if repair.Agent != nil {
			cost += repair.Agent.CostUSD
		}
		switch {
		case repair.Patch != "":
			found["ready"]++
		case repair.Agent != nil:
			found["without a result"]++
		default:
			found["not tried"]++
		}
	}
	return cost, counts([]string{"ready", "without a result", "not tried"}, found)
}

func (v *visit) describe(open []triage.Outcome) []plan.Finding {
	var shown []plan.Finding
	for _, outcome := range open {
		if finding := v.findingOf(outcome); finding != nil && len(shown) < maxShown {
			shown = append(shown, v.show(*finding))
		}
	}
	return shown
}

func (v *visit) describePlans(plans []fix.Plan) []plan.Finding {
	var shown []plan.Finding
	for _, item := range plans[:min(len(plans), maxShown)] {
		shown = append(shown, v.show(item.Findings[0]))
	}
	return shown
}

func (v *visit) show(finding model.Finding) plan.Finding {
	shown := plan.Finding{
		ID: plan.Line(finding.Advisory.ID, maxName), Package: plan.Line(finding.Component.Name, maxName),
		Rating: finding.Advisory.Severity.String(), HasUpdate: finding.FixedVersion != "",
	}
	if answer := triage.Find(v.found.Triage.Answers, finding); answer != nil {
		shown.Affects = string(answer.Verdict)
	}
	if finding.Advisory.EPSS != nil {
		shown.ChanceOfAttacks = finding.Advisory.EPSS.Score
	}
	return shown
}

func describePlaces(places []model.Weakness) []plan.Finding {
	var shown []plan.Finding
	for _, place := range places[:min(len(places), maxShown)] {
		shown = append(shown, plan.Finding{ID: plan.Line(place.ID(), maxName), Rating: place.Severity.String()})
	}
	return shown
}
