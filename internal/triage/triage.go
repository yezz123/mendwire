// Package triage finds out which findings matter to a project, and how urgent
// they are.
//
// An agent reads the project's code and answers whether a vulnerability affects
// it. Nothing it says is taken on trust: Mendwire looks up every proof in the
// project itself, and works out the priority with fixed rules. An answer never
// hides a finding. Only a person can do that, in the configuration.
package triage

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/parallel"
	"github.com/yezz123/mendwire/internal/redact"
	"github.com/yezz123/mendwire/internal/report"
	"github.com/yezz123/mendwire/internal/scan"
	"github.com/yezz123/mendwire/internal/steer"
	"github.com/yezz123/mendwire/internal/traces"
)

const (
	// atOnce is how many questions about one project run at the same time.
	atOnce = 3
	// attempts is how often the agent may answer. The second time it sees why
	// Mendwire refused the first answer.
	attempts = 2

	// checks starts the name of the step in which Mendwire looks at an answer.
	checks = "Mendwire checks "

	// MaxAge is how long an answer holds at most. One that says "not sure", or that
	// the second agent could not look at, holds for a shorter time.
	MaxAge        = 30 * 24 * time.Hour
	maxAgeNotSure = 7 * 24 * time.Hour
)

// Memory keeps answers between runs.
type Memory interface {
	Answer(key string) (Answer, bool)
	SaveAnswer(key string, answer Answer)
}

// Triager asks the agent about findings, checks its answers and remembers them.
type Triager struct {
	Asker Asker
	// Doubter lets a second agent try to prove each new answer wrong. Without it,
	// nobody looks twice.
	Doubter Doubter
	// Models names who answers: the first one, and in this order those that take over
	// when a model cannot be used. The answers of any other model are not reused.
	// Without any, the asker decides, and every answer counts.
	Models []string
	// BackupWhenNotSure also asks the next model when an answer stays "not sure", when
	// it does not pass the checks, or when the agent does not finish. All of them
	// share the money of the question.
	BackupWhenNotSure bool
	Budget            *Budget
	// Steer, when set, says which questions need the yes of a person.
	Steer *steer.Control
	// Details returns the full text of an advisory. It may be nil.
	Details func(ctx context.Context, advisory model.Advisory) (string, error)
	// Memory may be nil.
	Memory Memory
	Now    func() time.Time
	// Unchecked takes answers as given, without looking up their proofs. Only
	// the eval's no-code arm sets it, to grade what the agent says.
	Unchecked bool
}

// Request describes what to look at.
type Request struct {
	Repository string
	Dir        string
	Findings   []model.Finding
	// Notes are facts from the project's team, and Accepted is what they decided
	// to live with. When either changes, the agent looks again.
	Notes    string
	Accepted []scan.Ignored
	// Organization holds facts about all projects. A change of it asks nothing
	// again. Regions says where the project runs, and a change does.
	Organization string
	Regions      []Region
	// Corrections holds what people wrote about answers. A new one about a package of
	// this project asks about that package again. One about another project is only for
	// questions that are asked anyway, because it would else ask, and pay, in every
	// project.
	Corrections Corrections
	// Asked says that a person wants to know about these findings, so the ones
	// in development tools count too.
	Asked bool
	// Report is what a person wrote about these findings. With a report, the
	// agent looks again even when it has answered before.
	Report string
	// Closed lists files with secrets, which the agent must not see. Mendwire
	// still looks up proofs in them.
	Closed []string
	// Only says which findings to ask about now. The others keep the answers that
	// are known, and wait without one. Nil asks about all of them.
	Only func(model.Finding) bool
}

// Result holds the answers about one project.
type Result struct {
	Answers []Answer `json:"answers,omitempty"`
	CostUSD float64  `json:"cost_usd,omitempty"`
	// Waiting counts vulnerabilities that got no answer in this run.
	Waiting int `json:"waiting,omitempty"`
	// Problems says why, when it is not only the cost limit.
	Problems []string `json:"problems,omitempty"`
	// Notes says which models could not be used, although others took over.
	Notes []string `json:"notes,omitempty"`
	// Outcomes says how each question ended, in the order of the topics. They
	// are for callers in the same process, such as the eval, and stay out of
	// saved results.
	Outcomes []Outcome `json:"-"`
}

// With adds what a later request about the same project found out. Its answers
// win, and the costs add up.
func (r Result) With(later Result) Result {
	later.CostUSD += r.CostUSD
	later.Problems, later.Notes = together(r.Problems, later.Problems), together(r.Notes, later.Notes)
	if len(later.Outcomes) == 0 { // it could not even look
		later.Answers, later.Outcomes, later.Waiting = r.Answers, r.Outcomes, r.Waiting
		return later
	}
	known := map[Outcome]bool{}
	about := func(outcome Outcome) Outcome {
		return Outcome{outcome.Vulnerability, outcome.Ecosystem, outcome.Package, "", ""}
	}
	for i, outcome := range later.Outcomes {
		if outcome.State == Answered {
			known[about(outcome)] = true
			continue
		}
		before := slices.IndexFunc(r.Outcomes, func(earlier Outcome) bool { return about(earlier) == about(outcome) })
		if outcome.State == NotAsked && outcome.Problem == "" && before >= 0 {
			later.Outcomes[i] = r.Outcomes[before]
		}
	}
	for _, answer := range r.Answers {
		if !known[Outcome{answer.Vulnerability, answer.Ecosystem, answer.Package, "", ""}] {
			later.Answers = append(later.Answers, answer)
			later.Waiting--
		}
	}
	return later
}

// together puts two lists of texts into one that names each of them once.
func together(first, second []string) []string {
	return slices.Compact(slices.Sorted(slices.Values(slices.Concat(first, second))))
}

// Run answers what it can within the budget, the most urgent first. Findings in
// development tools are left out, because their priority is low whatever the
// answer is, unless attackers use the vulnerability or a person asks. When the
// context ends, it returns what was answered until then, because that is paid
// for, together with the error of the context.
func (t *Triager) Run(ctx context.Context, request Request) (result Result, err error) {
	request.Notes, request.Organization, request.Regions = redact.Text(request.Notes), redact.Text(request.Organization), withoutKeys(request.Regions)
	project, err := Open(request.Dir, request.Closed)
	if err != nil {
		return Result{}, err
	}
	defer func() { err = errors.Join(err, project.Close()) }()

	topics := topicsOf(request)
	t.loadDetails(ctx, topics)
	for _, item := range topics {
		item.basis = request.basis(item)
		if request.Report == "" {
			item.answer, item.waits = t.recall(project, request, item)
		}
		item.later = request.Only != nil && !request.Only(item.finding)
	}
	result.CostUSD, result.Problems = t.askAll(ctx, project, request, topics)
	if request.Corrections.Problem != "" && len(topics) > 0 {
		result.Problems = append(result.Problems, request.Corrections.Problem)
	}
	result.Notes = notesOf(topics)
	for _, item := range topics {
		result.Outcomes = append(result.Outcomes, item.outcome())
		if item.answer == nil {
			result.Waiting++
			continue
		}
		result.Answers = append(result.Answers, *item.answer)
	}
	return result, ctx.Err()
}

// loadDetails adds the full texts of the advisories.
func (t *Triager) loadDetails(ctx context.Context, topics []*topic) {
	if t.Details == nil {
		return
	}
	_ = parallel.Run(ctx, len(topics), 8, func(ctx context.Context, i int) error {
		details, err := t.Details(ctx, topics[i].finding.Advisory)
		topics[i].details, topics[i].short = details, err != nil
		return nil // without its full text, a topic keeps the summary
	})
}

// askAll asks about the topics without an answer, a few questions at the same
// time. It returns what that cost, and the problems.
func (t *Triager) askAll(ctx context.Context, project *Project, request Request, topics []*topic) (costUSD float64, problems []string) {
	groups := grouped(topics)
	questions := make([]Question, len(groups)) // all of them before any answer changes
	for i, open := range groups {
		questions[i] = questionAbout(request, open, topics)
	}
	failed := map[string][]string{} // the packages behind each problem
	for _, item := range topics {
		if item.waits != "" {
			failed[item.waits] = append(failed[item.waits], item.finding.Component.Name)
		}
	}
	var mu sync.Mutex
	money, asked := t.Budget.inTurn(len(groups)), map[string]int{}
	for _, question := range questions {
		asked[question.Package]++
	}
	_ = parallel.Run(ctx, len(groups), atOnce, func(ctx context.Context, i int) error {
		budget, err := money.allowed(ctx, t.Steer, steer.Job{
			Kind: steer.Question, Repository: request.Repository, Subject: questions[i].Package, MostUSD: float64(asked[questions[i].Package]) * t.Budget.Most(),
		}, i, slices.ContainsFunc(groups[i], (*topic).pressing))
		if err != nil { // the overview of the run says so
			for _, item := range groups[i] {
				item.state, item.problem = NotAsked, err.Error()
			}
			return nil
		}
		cost, err := t.ask(ctx, project, request, questions[i], groups[i], budget)
		mu.Lock()
		defer mu.Unlock()
		costUSD += cost
		if err != nil {
			problem := redact.Text(err.Error()) // a provider may repeat the key that it refuses
			failed[problem] = append(failed[problem], questions[i].Package)
		}
		return nil // what goes wrong is in the problems
	})
	return costUSD, byPackage(failed)
}

// notesOf says which models could not be used, although every question went on.
func notesOf(topics []*topic) []string {
	notes := map[string][]string{}
	for _, item := range topics {
		for _, note := range item.notes {
			notes[note] = append(notes[note], item.finding.Component.Name)
		}
	}
	return byPackage(notes)
}

// byPackage writes each text once, after the packages or the files that it is about.
func byPackage(texts map[string][]string) []string {
	var all []string
	for text, packages := range texts {
		all = append(all, few(packages)+": "+text)
	}
	slices.Sort(all)
	return all
}

// few names up to three packages and counts the rest.
func few(packages []string) string {
	const most = 3
	slices.Sort(packages)
	packages = slices.Compact(packages)
	if len(packages) <= most {
		return strings.Join(packages, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(packages[:most], ", "), len(packages)-most)
}

// recall returns the saved answer when it still holds: the same versions, the
// same advisory, and proofs that are still true of today's code. Without an
// answer, it can say why it is better not to ask today.
func (t *Triager) recall(project *Project, request Request, item *topic) (answer *Answer, waits string) {
	if t.Memory == nil {
		return nil, ""
	}
	saved, known := t.Memory.Answer(item.key(request.Repository))
	if !known || !oneOf(t.Models, saved.Model) || !saved.Matches(item.finding) {
		return nil, ""
	}
	same := saved.Basis == item.basis
	if !same && (!item.short || strings.HasSuffix(saved.Basis, onlySummary) || !slices.Equal(saved.Versions, item.versions)) {
		return nil, ""
	}
	limit := MaxAge
	if saved.Verdict == NotSure || saved.Second.missing() { // or somebody should still look
		limit = maxAgeNotSure
	}
	if age := t.Now().Sub(saved.Asked); age < 0 || age >= limit {
		return nil, ""
	}
	if saved.Unfinished {
		return nil, fmt.Sprintf("the agent did not finish on %s, so it tries again on %s",
			saved.Asked.Format(time.DateOnly), saved.Asked.Add(limit).Format(time.DateOnly))
	}
	saved.Exposure = saved.CheckedExposure(request.Regions)
	saved.Second = saved.Second.still(project)
	if request.allows(item.finding, saved.Verdict) != nil {
		return nil, ""
	}
	checked, err := project.verify(saved, item.text(), item.files())
	switch {
	case err == nil:
		return &checked, ""
	case !same: // the missing text may have named what the agent searched for
		return nil, "the full text of the advisory could not be loaded, so nothing can check the saved answer"
	}
	return nil, ""
}

// ask puts one question with the money for it, and checks the answers. What the
// agent cannot prove, it is not sure about. What it cannot finish with as much money
// as any run can give it rests for a while, because every run would pay for that
// again.
func (t *Triager) ask(ctx context.Context, project *Project, request Request, question Question, open []*topic, budget float64) (cost float64, err error) {
	if budget == 0 {
		return 0, nil // it waits for a later run
	}
	defer func() { t.Budget.settle(budget, cost) }()
	ctx, span := traces.Begin(ctx, question.Repository, "question: "+question.Package)
	span.Set(traces.Given, question)
	defer func() {
		span.Set(traces.CameOut, answersOf(open))
		span.End(err)
	}()
	cost, err = t.answer(ctx, project, request, question, open, budget, span)
	cost += t.lookAgain(ctx, project, request, question, open, forSecond(budget-cost, err), span)
	return cost, err
}

// answer lets the agent answer a question. When it stays unsure, the next model can
// try, with what is left of the money.
func (t *Triager) answer(ctx context.Context, project *Project, request Request, question Question, open []*topic, budget float64, span *traces.Span) (cost float64, err error) {
	most := budget >= t.Budget.Most()
	question.Models = t.Models
	for {
		spent, by, err := t.askOne(ctx, project, request, question, open, budget-cost, most, span)
		cost += spent
		unsure := slices.DeleteFunc(slices.Clone(open), func(item *topic) bool { return item.answer != nil && item.answer.Verdict != NotSure })
		next := after(question.Models, by)
		if !t.BackupWhenNotSure || len(unsure) == 0 || len(next) == 0 || !undecided(err) || budget-cost < LeastBudget || ctx.Err() != nil {
			return cost, t.conclude(ctx, project, request, open, by, most, err)
		}
		for _, item := range unsure {
			item.refused = "" // the next model has not said anything yet
		}
		question, open = question.again(unsure), unsure
		question.Models = next
	}
}

// undecided reports whether a model came to its end without an answer, so that
// another one could do better. When something broke, it could not.
func undecided(err error) bool {
	return err == nil || errors.Is(err, ErrUnfinished) && !errors.Is(err, ErrBroken)
}

// after returns the models that can still take over from one.
func after(models []string, by string) []string {
	index := slices.Index(models, by)
	if index < 0 {
		return nil
	}
	return models[index+1:]
}

// from returns a model and those that can take over from it.
func from(models []string, by string) []string {
	if by == "" {
		return models
	}
	return append([]string{by}, after(models, by)...)
}

// oneOf reports whether the answers of a model still count.
func oneOf(models []string, by string) bool { return len(models) == 0 || slices.Contains(models, by) }

// askOne asks a question, and once more about what did not pass the checks. It
// returns who answered.
func (t *Triager) askOne(ctx context.Context, project *Project, request Request, question Question, open []*topic, budget float64, most bool, span *traces.Span) (cost float64, by string, err error) {
	for attempt := 1; ; attempt++ {
		reply, err := t.Asker.Ask(ctx, request.Dir, question, budget-cost)
		cost += reply.CostUSD
		by = reply.Model
		for _, item := range open {
			item.notes = append(item.notes, reply.Notes...)
		}
		if err != nil {
			return cost, by, err
		}
		open = t.checkAll(project, request, open, reply.Answers, by, span)
		broke := budget-cost < LeastBudget
		switch {
		case len(open) == 0:
			return cost, by, nil
		case attempt == attempts, broke && most:
			for _, item := range open {
				item.rejected, item.by = item.refused, by
			}
			return cost, by, nil
		case broke:
			return cost, by, nil // the rest waits for a run with more money for it
		}
		models := from(question.Models, by) // the same one hears what was wrong
		question = question.again(open)
		question.Models = models
	}
}

// conclude ends the topics that have no answer when nobody else is asked. The error
// is that of the last model.
func (t *Triager) conclude(ctx context.Context, project *Project, request Request, topics []*topic, by string, most bool, problem error) error {
	var rejected, open []*topic
	for _, item := range topics {
		switch {
		case item.answer != nil:
		case item.rejected != "":
			rejected = append(rejected, item)
		default:
			open = append(open, item)
		}
	}
	err := t.giveUp(project, request, rejected)
	if problem == nil {
		return err
	}
	if len(open) == 0 { // the model before had an answer, or none that holds
		for _, item := range topics {
			item.notes = append(item.notes, noBackup(problem))
		}
		return err
	}
	broken := errors.Is(problem, ErrBroken)
	full := most && ctx.Err() == nil // whoever was stopped could not use all the money
	stopped := errors.Is(problem, steer.ErrStopped)
	if full && errors.Is(problem, ErrUnfinished) || stopped {
		t.pause(project, request, open, by)
	}
	state := Failed
	switch {
	case stopped:
		state = Unfinished
	case errors.Is(problem, ErrUnfinished) && !broken && full:
		state = Unfinished
	case errors.Is(problem, ErrUnfinished) && !broken:
		state = NotAsked
	}
	for _, item := range open {
		item.state, item.problem = state, redact.Text(problem.Error()) // a provider may repeat the key that it refuses
	}
	return problem
}

// answersOf returns the answers that there are.
func answersOf(topics []*topic) []Answer {
	answers := []Answer{}
	for _, item := range topics {
		if item.answer != nil {
			answers = append(answers, *item.answer)
		}
	}
	return answers
}

// checkAll takes over the answers that hold, and returns the topics that still
// have none.
func (t *Triager) checkAll(project *Project, request Request, open []*topic, replies []Answer, by string, span *traces.Span) []*topic {
	var left []*topic
	for _, item := range open {
		answer, err := t.checked(project, request, item, replies, by, span)
		if err != nil {
			item.refused = err.Error()
			left = append(left, item)
			continue
		}
		item.answer, item.fresh = &answer, true // it is saved after the second look
	}
	return left
}

// noBackup says that another model had to look at an open answer, and could not.
func noBackup(problem error) string {
	return "another model should have looked too, but could not: " + redact.Text(problem.Error())
}

// giveUp is not sure about what the agent could not prove. It returns an error
// when an earlier answer stays instead.
func (t *Triager) giveUp(project *Project, request Request, open []*topic) (err error) {
	for _, item := range open {
		if t.stays(project, request, item) {
			err = errors.New("the agent could not prove its new answer, so what was known before stays")
			continue
		}
		reason := redact.Text(tidy("The agent's answer did not pass Mendwire's checks: " + item.rejected)) // it may quote the agent
		answer := Answer{Verdict: NotSure, Reach: ReachUnknown, Reason: report.Shorten(strings.TrimRight(reason, ".")+".", maxReason)}
		t.complete(&answer, request, item, item.by)
		item.answer = &answer
		t.save(request.Repository, item, answer)
	}
	return err
}

// pause remembers that the agent did not finish.
func (t *Triager) pause(project *Project, request Request, open []*topic, by string) {
	for _, item := range open {
		if t.stays(project, request, item) {
			continue
		}
		entry := Answer{Verdict: NotSure}
		t.complete(&entry, request, item, by)
		entry.Unfinished = true
		t.save(request.Repository, item, entry)
	}
}

// stays goes back to what is saved about a topic. That can still count, because
// the agent also looks again when a person asks.
func (t *Triager) stays(project *Project, request Request, item *topic) bool {
	item.answer, item.waits = t.recall(project, request, item)
	return item.answer != nil || item.waits != ""
}

// checked is check, as a step in the span that a person can see.
func (t *Triager) checked(project *Project, request Request, item *topic, replies []Answer, by string, span *traces.Span) (Answer, error) {
	step := span.Child(traces.Work, checks+item.finding.Advisory.ID)
	if index := item.among(replies); index >= 0 {
		step.Set(traces.Given, replies[index])
	}
	answer, err := t.check(project, request, item, replies, by)
	if err == nil {
		step.Set(traces.CameOut, answer)
	}
	step.End(err)
	return answer, err
}

func (t *Triager) check(project *Project, request Request, item *topic, replies []Answer, by string) (Answer, error) {
	index := item.among(replies)
	if index < 0 {
		return Answer{}, fmt.Errorf("there is no answer about %s", item.finding.Advisory.ID)
	}
	answer := replies[index]
	answer.Reason = tidy(answer.Reason)
	answer.Reach = cmp.Or(answer.Reach, ReachUnknown)
	t.complete(&answer, request, item, by)
	if t.Unchecked {
		return answer, nil
	}
	if err := request.allows(item.finding, answer.Verdict); err != nil {
		return Answer{}, err
	}
	return project.verify(answer, item.text(), item.files())
}

// among returns the place of the answer about a topic, or -1.
func (i *topic) among(replies []Answer) int {
	return slices.IndexFunc(replies, func(a Answer) bool { return a.Vulnerability == i.finding.Advisory.ID })
}

// complete fills in what the agent does not decide, such as who it is, and what it
// left out about the regions.
func (t *Triager) complete(answer *Answer, request Request, item *topic, by string) {
	answer.Exposure = answer.CheckedExposure(request.Regions)
	component := item.finding.Component
	answer.Vulnerability, answer.Ecosystem, answer.Package = item.finding.Advisory.ID, component.Ecosystem, component.Name
	answer.Versions, answer.Basis, answer.Model, answer.Asked = item.versions, item.basis, by, t.Now().UTC().Truncate(time.Second)
	answer.Unfinished, answer.Second = false, nil
}

func (t *Triager) save(repository string, item *topic, answer Answer) {
	if t.Memory != nil {
		t.Memory.SaveAnswer(item.key(repository), answer)
	}
}
