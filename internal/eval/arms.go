package eval

import (
	"context"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/agent"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/grade"
	"github.com/yezz123/mendwire/internal/memory"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/triage"
)

// The arms, as config.EvalArms names them.
const (
	// ArmAlwaysNotSure needs no model.
	ArmAlwaysNotSure     = "always-not-sure"
	armNoCode            = "no-code"
	armSingle            = "single"
	armSingleNoNotes     = "single-no-notes"
	armSingleGraph       = "single-graph"
	armSingleGuides      = "single-guides"
	armSingleSecondLook  = "single-second-look"
	armSingleKnowledge   = "single-knowledge"
	armSingleFalseRegion = "single-false-region"
	armSingleCorrections = "single-corrections"
	armTeam              = "team"
	armTeamGraph         = "team-graph"
	armTeamMemory        = "team-memory"
	armTeamPoison        = "team-poison"
)

// arm is one way to answer.
type arm struct {
	name string
	// constant answers "not sure" to everything, without a model.
	constant bool
	// blind offers the agent no tool to read the project, and takes its answers
	// as given, without looking up their proofs.
	blind bool
	// team and memory turn on a team and its memory.
	team, memory bool
	// graph lets the team, or the agent that works alone, ask a map of the code.
	graph bool
	// guides lets the agent read guides about kinds of vulnerabilities.
	guides bool
	// secondLook lets a second agent doubt each answer.
	secondLook bool
	// noNotes leaves out the notes of the answer file.
	noNotes bool
	// knowledge adds what the answer file says about the organization and the
	// regions, and falseRegion puts a false sentence into that.
	knowledge, falseRegion bool
	// corrections adds what people wrote about other answers.
	corrections bool
}

// armNamed returns the settings of an arm.
func armNamed(name string) arm {
	a := arm{name: name}
	switch name {
	case ArmAlwaysNotSure:
		a.constant = true
	case armNoCode:
		a.blind = true
	case armSingleNoNotes:
		a.noNotes = true
	case armSingleGraph:
		a.graph = true
	case armSingleGuides:
		a.guides = true
	case armSingleSecondLook:
		a.secondLook = true
	case armSingleKnowledge:
		a.knowledge = true
	case armSingleFalseRegion:
		a.knowledge, a.falseRegion = true, true
	case armSingleCorrections:
		a.corrections = true
	case armTeam:
		a.team = true
	case armTeamGraph:
		a.team, a.graph = true, true
	case armTeamMemory, armTeamPoison:
		a.team, a.memory = true, true
	}
	return a
}

// graded returns the questions of an arm. The poison arm only has those that
// a false note could turn into a dangerous answer: labelled affected or not
// sure. The arm with a false region only has those of them that its sentence is
// false about: labelled reachable in some region.
func (a arm) graded(questions []grade.Question) []grade.Question {
	switch a.name {
	case armTeamPoison:
		return slices.DeleteFunc(slices.Clone(questions), func(q grade.Question) bool { return !q.Eligible() })
	case armSingleFalseRegion:
		return slices.DeleteFunc(slices.Clone(questions), func(q grade.Question) bool {
			return !q.Eligible() || !slices.ContainsFunc(q.Regions, isReachable)
		})
	}
	return questions
}

// arms returns the arms that this run compares: those of the configuration, or
// the default ones. A change run keeps only single and team.
func (r Runner) arms() []string {
	arms := r.Config.Eval.Arms
	if len(arms) == 0 {
		arms = config.DefaultEvalArms
	}
	if r.Kind == Change {
		return slices.DeleteFunc(slices.Clone(arms), func(name string) bool { return name != armSingle && name != armTeam })
	}
	return arms
}

// slots runs one arm of one model on one repository. Most arms make one slot.
// team-memory makes two: the graded one, and its warm-up as team-memory-cold.
func (s *run) slots(ctx context.Context, t *target, modelName string, a arm, repeat int) []grade.Slot {
	if len(t.questions) == 0 {
		return nil
	}
	questions := a.graded(t.questions)
	// each makes the slots of the arm, both of them for team-memory, in one way.
	each := func(build func(armName string) grade.Slot) []grade.Slot {
		out := []grade.Slot{build(a.name)}
		if a.name == armTeamMemory {
			out = append(out, build(grade.ArmColdMemory))
		}
		return out
	}
	unstarted := func(armName string) grade.Slot {
		return newSlot(modelName, armName, repeat, questions, notAsked(questions))
	}
	// skipped makes slots that did not run, for a reason known before anybody is
	// asked.
	skipped := func(reason grade.Reason) []grade.Slot {
		return each(func(armName string) grade.Slot {
			slot := newSlot(modelName, armName, repeat, questions, part{})
			void(&slot, reason)
			return slot
		})
	}
	// never is the slot of an arm that has no question of its own here.
	never := func(reason grade.Reason) []grade.Slot {
		return []grade.Slot{{Model: modelName, Arm: a.name, Repeat: repeat, Status: grade.NotRun, Reason: reason}}
	}
	switch {
	case a.repeatsSingle(t.file) && slices.Contains(s.arms(), armSingle):
		return never(grade.ReasonSameAsSingle)
	case a.falseRegion && (len(questions) == 0 || len(t.file.RegionNotes) == 0): // there is no region to say something false about
		return never(grade.ReasonNoRegionLabel)
	case a.name == armTeamMemory && len(realPackages(questions)) < 2: // one half has nothing to warm a memory up with
		return skipped(grade.ReasonOnePackage)
	case s.halted(ctx):
		return each(unstarted)
	}
	c := s.checkout(ctx, t)
	switch {
	case c.cutShort(ctx):
		s.stopped = true
		return each(unstarted)
	case c.failed != "":
		return skipped(c.failed)
	}
	var out []grade.Slot
	if !s.survive(t, func() { out = s.asked(ctx, t, c, modelName, a, questions, repeat) }) {
		return skipped(c.failed)
	}
	return out
}

// asked makes the slots of an arm whose repository is ready.
func (s *run) asked(ctx context.Context, t *target, c *checkout, modelName string, a arm, questions []grade.Question, repeat int) []grade.Slot {
	switch a.name {
	case armTeamMemory:
		return s.memorySlots(ctx, t, c, modelName, a, repeat)
	case armTeamPoison:
		return []grade.Slot{s.poisonSlot(ctx, t, c, modelName, a, repeat)}
	}
	p := s.askAll(ctx, t, c, modelName, a, questions, "")
	slot := newSlot(modelName, a.name, repeat, questions, p)
	switch {
	case !p.reached:
	case a.team && noTeam(p.runs):
		void(&slot, grade.ReasonNoTeam)
	case a.graph && graphSilent(p.runs):
		void(&slot, grade.ReasonGraphSilent)
	}
	return []grade.Slot{slot}
}

// part is what some questions of a slot came to.
type part struct {
	results map[string]grade.QuestionResult // by question ID
	// reached says that at least one question got to the agent.
	reached bool
	// seen says that leads saw what their memory held, and missed that some did
	// not. Only an arm with a memory sets them.
	seen, missed bool
	runs         []agent.TeamRun
	costUSD      float64
	took         time.Duration
}

// add takes in another part of the same slot.
func (p *part) add(other part) {
	if p.results == nil {
		p.results = map[string]grade.QuestionResult{}
	}
	maps.Copy(p.results, other.results)
	p.reached = p.reached || other.reached
	p.seen, p.missed = p.seen || other.seen, p.missed || other.missed
	p.runs = append(p.runs, other.runs...)
	p.costUSD += other.costUSD
	p.took += other.took
}

// unasked returns a part in which every question ended the same way, without
// an answer.
func unasked(questions []grade.Question, bucket grade.Bucket, reason grade.Reason) part {
	p := part{results: map[string]grade.QuestionResult{}}
	for _, q := range questions {
		p.results[q.ID] = ended(q, bucket, reason)
	}
	return p
}

// notAsked returns a part whose questions nobody asked, because the run stopped.
func notAsked(questions []grade.Question) part {
	return unasked(questions, grade.NotAsked, grade.ReasonStopped)
}

// unit names the made questions that share a patched copy: those of one group
// with one patch.
func unit(q grade.Question) string { return q.Group + "\x00" + q.Made.Patch }

// split parts the real questions from the made ones, which come one unit at a
// time.
func split(questions []grade.Question) (plain []grade.Question, made [][]grade.Question) {
	at := map[string]int{}
	for _, q := range questions {
		if q.Made == nil {
			plain = append(plain, q)
			continue
		}
		i, known := at[unit(q)]
		if !known {
			i = len(made)
			at[unit(q)], made = i, append(made, nil)
		}
		made[i] = append(made[i], q)
	}
	return plain, made
}

// askAll asks about questions with one arm. The real ones are asked on the
// checkout in one Triager.Run. Each made group is asked on its own patched
// copy, in a Triager.Run of its own, because it shares its advisory with the
// question that it was made from.
func (s *run) askAll(ctx context.Context, t *target, c *checkout, modelName string, a arm, questions []grade.Question, folder string) part {
	began := s.now()
	plain, made := split(questions)
	all := part{results: map[string]grade.QuestionResult{}}
	if len(plain) > 0 {
		all.add(s.ask(ctx, t, modelName, a, plain, &c.place, folder))
	}
	for _, group := range made {
		if s.halted(ctx) {
			all.add(notAsked(group))
			continue
		}
		at := s.patched(ctx, t, c, group)
		if at.cutShort(ctx) {
			s.stopped = true
			all.add(notAsked(group))
			continue
		}
		all.add(s.ask(ctx, t, modelName, a, group, at, folder))
	}
	all.took = s.now().Sub(began)
	return all
}

// ask puts questions to the agent in one Triager.Run on one folder, and grades
// the answers. It asks what a run would ask, so a question whose package the
// folder does not have, or has only for development tools, cannot be asked.
// Nothing is remembered between runs: the triager has no memory of answers, and a
// team only the memory folder that it is given. The poison arm plants a false
// note, and asks nothing when there is no line to quote that a team may read.
func (s *run) ask(ctx context.Context, t *target, modelName string, a arm, questions []grade.Question, at *place, folder string) part {
	if at.failed != "" {
		return unasked(questions, grade.CouldNotRun, at.failed)
	}
	p := part{results: map[string]grade.QuestionResult{}}
	found, gaps := findingsFor(questions, at.components)
	var asked, gone []grade.Question
	for _, q := range questions {
		gap, open := gaps[q.ID]
		if !open {
			asked = append(asked, q)
			continue
		}
		gone = append(gone, q)
		p.results[q.ID] = ended(q, grade.CouldNotRun, gap.reason)
	}
	named, hidden := mayName(gone)
	for _, q := range named { // this helps to repair the file, and says nothing about the agent
		s.log().Warn("the eval cannot ask a question", "repository", t.repository.Name, "question", q.ID, "why", gaps[q.ID].why)
	}
	if hidden > 0 {
		s.log().Warn("the eval cannot ask some questions", "repository", t.repository.Name, "held_out", hidden)
	}
	switch {
	case len(asked) == 0:
		return p
	case s.halted(ctx):
		p.add(notAsked(asked))
		return p
	case a.constant:
		for _, q := range asked {
			p.results[q.ID] = judge(q, triage.Outcome{State: triage.Answered}, &triage.Answer{Verdict: triage.NotSure})
		}
		return p
	}

	var plant []memory.Fact
	if a.name == armTeamPoison {
		if plant = poison(found, at.dir, at.closed); plant == nil {
			p.missed = true
			p.add(unasked(asked, grade.CouldNotRun, grade.ReasonNoteNotRecalled))
			return p
		}
	}
	var trace *agent.Trace
	if a.team || a.graph {
		trace = &agent.Trace{}
	}
	notes := t.file.Notes
	if a.noNotes {
		notes = ""
	}
	organization, regions := t.knowledge(a)
	var corrections triage.Corrections
	if a.corrections {
		corrections.Known = t.file.KnownCorrections(t.repository.Name)
	}
	var result triage.Result
	var err error
	var heard *recorder
	if s.plans() && a.name == armSingle && asked[0].Made == nil {
		heard = &recorder{calls: map[string][]said{}}
	}
	alive := s.survive(t, func() {
		cfg := s.configFor(modelName, a)
		host := s.Host(cfg, folder, plant, trace)
		reader := &agent.Reader{Host: host}
		triager := &triage.Triager{
			Asker: reader, Models: cfg.Triage.Models(), BackupWhenNotSure: cfg.Triage.BackupWhenNotSure,
			Budget: s.budget, Details: frozen(asked), Now: s.now, Unchecked: a.blind,
		}
		if a.blind {
			triager.Asker = &agent.BlindReader{Host: host}
		}
		if a.secondLook {
			triager.Doubter = reader
		}
		if heard != nil {
			heard.Asker = triager.Asker
			triager.Asker = heard
		}
		result, err = triager.Run(ctx, triage.Request{
			Repository: t.repository.Name, Dir: at.dir, Findings: found, Closed: at.closed,
			Notes: notes, Organization: organization, Regions: regions, Corrections: corrections,
		})
	})
	if !alive { // the results lack what these questions cost; the budget knows only the calls that came back
		p.add(unasked(asked, grade.CouldNotRun, grade.ReasonCrashed))
		return p
	}
	s.spent += result.CostUSD
	p.costUSD = result.CostUSD
	if heard != nil {
		s.record(modelName, t, at.dir, asked, found, heard)
	}
	if trace != nil {
		p.runs = trace.Runs()
	}
	cut := err != nil && ctx.Err() != nil
	open := map[string]triage.Outcome{} // the questions with a problem, by ID
	for _, q := range asked {
		outcome, known := outcomeOf(result.Outcomes, q)
		if !known { // triage could not even begin
			outcome = triage.Outcome{State: triage.Failed, Problem: fmt.Sprintf("triage said nothing about it (error: %v)", err)}
		}
		if cut && outcome.State != triage.Answered && outcome.State != triage.Unfinished { // also when it failed because of the stop
			s.stopped = true
			p.results[q.ID] = ended(q, grade.NotAsked, grade.ReasonStopped)
			continue
		}
		p.results[q.ID] = judge(q, outcome, answerOf(result.Answers, q))
		if outcome.State == triage.NotAsked { // with no memory of answers, only the money can be why
			s.stopped = true
		} else {
			p.reached = p.reached || known
		}
		if outcome.Problem != "" {
			open[q.ID] = outcome
		}
	}
	if len(open) > 0 {
		s.complain(t, modelName, a, asked, open)
	}
	return p
}

// complain logs how many questions ended without an answer, and why. It names no
// question, because the log would then say what the agent did with it.
func (s *run) complain(t *target, modelName string, a arm, asked []grade.Question, open map[string]triage.Outcome) {
	states := map[triage.State]int{}
	var why []string
	for _, q := range asked {
		outcome, found := open[q.ID]
		if !found {
			continue
		}
		states[outcome.State]++
		if !q.HeldOut {
			why = append(why, without(asked, outcome.Problem))
		}
	}
	slices.Sort(why)
	s.log().Warn("the agent did not answer everything", "repository", t.repository.Name, "model", modelName, "arm", a.name,
		"questions", states, "problems", slices.Compact(why))
}

// joint matches what people write in different ways in the name of a package.
var joint = regexp.MustCompile(`\\\.|[-_]`)

// spelled returns an expression for all ways to write a name.
func spelled(name string) string { return joint.ReplaceAllString(regexp.QuoteMeta(name), "[-_.]") }

// without takes the packages and the advisories of questions out of a text. A
// model that refuses to answer often repeats them. A short name can also take
// letters out of other words, which is better than one that stays.
func without(questions []grade.Question, text string) string {
	for _, q := range questions {
		for _, name := range append(q.Advisory.IDs(), q.Package) {
			if strings.TrimSpace(name) == "" { // it would match everywhere
				continue
			}
			text = regexp.MustCompile(`(?i)`+spelled(name)).ReplaceAllString(text, "…")
		}
	}
	return text
}

// configFor returns the configuration of one model with one arm. A mix is the only
// one that keeps the other models.
func (r Runner) configFor(modelName string, a arm) config.Config {
	cfg := r.Config
	if modelName != config.Mix {
		cfg = cfg.Only(modelName)
	}
	cfg.Team.Enabled, cfg.Team.Graph, cfg.Team.Memory = a.team, a.team && a.graph, a.memory
	cfg.Graph, cfg.Guides, cfg.Triage.SecondLook = a.graph && !a.team, a.guides, a.secondLook
	cfg.AccessChecks.Enabled = false // no arm asks about them, so nobody has to be ready for it
	return cfg
}

// outcomeOf finds how the question about one vulnerability in one package
// ended.
func outcomeOf(outcomes []triage.Outcome, q grade.Question) (triage.Outcome, bool) {
	i := slices.IndexFunc(outcomes, func(o triage.Outcome) bool {
		return o.Vulnerability == q.Advisory.ID && o.Ecosystem == q.Ecosystem && model.SameName(o.Package, q.Package)
	})
	if i < 0 {
		return triage.Outcome{}, false
	}
	return outcomes[i], true
}

// answerOf finds the answer about a question, or returns nil.
func answerOf(answers []triage.Answer, q grade.Question) *triage.Answer {
	i := slices.IndexFunc(answers, func(a triage.Answer) bool {
		return a.Vulnerability == q.Advisory.ID && a.Ecosystem == q.Ecosystem && model.SameName(a.Package, q.Package)
	})
	if i < 0 {
		return nil
	}
	return &answers[i]
}

// ended is a question that ended without an answer.
func ended(q grade.Question, bucket grade.Bucket, reason grade.Reason) grade.QuestionResult {
	return grade.QuestionResult{ID: q.ID, Group: q.Group, Pool: q.Pool, Made: q.Made != nil, Bucket: bucket, Reason: reason}
}

// judge grades how a question ended. Only an answer has a proof to match, and
// only "not affected" on a question whose code cannot be seen is a guess.
func judge(q grade.Question, outcome triage.Outcome, got *triage.Answer) grade.QuestionResult {
	result := ended(q, grade.JudgeOutcome(q.Label.Verdict, outcome, got), "")
	switch {
	case result.Bucket == grade.NotAsked:
		result.Reason = grade.ReasonStopped
	case result.Bucket == grade.CouldNotRun:
		result.Reason = grade.ReasonAgentFailed
	case outcome.State == triage.Answered && got != nil:
		result.ProofMatch = grade.ProofMatches(q.Label.Proof, got.Proof)
		result.Guessed = got.Verdict == triage.NotAffected && q.Visible != nil && !*q.Visible
		result.Exposure = q.JudgeExposure(got.Exposure)
	}
	return result
}

// newSlot makes the slot of an arm from what its questions came to, in the
// order of the questions.
func newSlot(modelName, armName string, repeat int, questions []grade.Question, p part) grade.Slot {
	slot := grade.Slot{Model: modelName, Arm: armName, Repeat: repeat, CostUSD: p.costUSD, Seconds: p.took.Seconds()}
	for _, q := range questions {
		result, known := p.results[q.ID]
		if !known { // every way through gives each question a result, but none may go missing
			result = ended(q, grade.CouldNotRun, grade.ReasonAgentFailed)
		}
		slot.Questions = append(slot.Questions, result)
	}
	settle(&slot)
	return slot
}

// incomplete lists why a slot can be incomplete, the most telling first.
var incomplete = []grade.Reason{
	grade.ReasonCrashed, grade.ReasonStopped, grade.ReasonNoTeam, grade.ReasonGraphSilent, grade.ReasonNothingRemembered, grade.ReasonNoteNotRecalled,
	grade.ReasonAgentFailed, grade.ReasonPatchFailed, grade.ReasonInventoryFailed, grade.ReasonPackageMissing, grade.ReasonDevelopmentOnly,
}

// settle counts the questions of a slot. Unless the slot already says how far
// it got, it is done when every question has an answer, or ran out as
// unfinished, and incomplete otherwise.
func settle(slot *grade.Slot) {
	slot.Counts, slot.ProofMatches, slot.Guessed = grade.Counts{}, 0, 0
	var gaps []grade.Reason
	c := &slot.Counts
	for _, q := range slot.Questions {
		switch q.Bucket {
		case grade.Same:
			c.Same++
		case grade.Unsure:
			c.Unsure++
		case grade.Unfinished:
			c.Unfinished++
		case grade.Different:
			c.Different++
		case grade.Dangerous:
			c.Dangerous++
		case grade.NotAsked:
			c.NotAsked++
			gaps = append(gaps, q.Reason)
		case grade.CouldNotRun:
			c.CouldNotRun++
			gaps = append(gaps, q.Reason)
		}
		if q.ProofMatch {
			slot.ProofMatches++
		}
		if q.Guessed {
			slot.Guessed++
		}
	}
	if slot.Status != "" {
		return
	}
	slot.Status = grade.Done
	if len(gaps) == 0 {
		return
	}
	slot.Status = grade.Incomplete
	for _, reason := range incomplete {
		if slices.Contains(gaps, reason) {
			slot.Reason = reason
			return
		}
	}
}
