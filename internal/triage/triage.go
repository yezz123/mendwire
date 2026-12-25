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
	// Model names who answers. The answers of another model are not reused.
	Model  string
	Budget *Budget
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
	// Outcomes says how each question ended, in the order of the topics. They
	// are for callers in the same process, such as the eval, and stay out of
	// saved results.
	Outcomes []Outcome `json:"-"`
}

// With adds what a later request about the same project found out. Its answers
// win, and the costs add up.
func (r Result) With(later Result) Result {
	later.CostUSD += r.CostUSD
	later.Problems = together(r.Problems, later.Problems)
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

// together puts two lists of problems into one that names each of them once.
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
	for problem, packages := range failed {
		problems = append(problems, few(packages)+": "+problem)
	}
	slices.Sort(problems)
	return costUSD, problems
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
	if !known || saved.Model != t.Model || !saved.Matches(item.finding) {
		return nil, ""
	}
	same := saved.Basis == item.basis
	if !same && (!item.short || strings.HasSuffix(saved.Basis, onlySummary) || !slices.Equal(saved.Versions, item.versions)) {
		return nil, ""
	}
	limit := MaxAge
	if saved.Verdict == NotSure || saved.Second != nil && saved.Second.Verdict == "" { // or somebody should still look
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
	if saved.Second != nil {
		second := *saved.Second
		second.Proof = project.holding(second.Proof)
		saved.Second = &second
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
	cost += t.lookAgain(ctx, project, request, question, open, budget-cost, span)
	return cost, err
}

// answer lets the agent answer a question, and tells it once what did not pass the
// checks.
func (t *Triager) answer(ctx context.Context, project *Project, request Request, question Question, open []*topic, budget float64, span *traces.Span) (cost float64, err error) {
	most := budget >= t.Budget.Most()
	for attempt := 1; ; attempt++ {
		reply, err := t.Asker.Ask(ctx, request.Dir, question, budget-cost)
		cost += reply.CostUSD
		if err != nil {
			broken := errors.Is(err, ErrBroken)
			full := most && ctx.Err() == nil // whoever was stopped could not use all the money
			stopped := errors.Is(err, steer.ErrStopped)
			if full && errors.Is(err, ErrUnfinished) || stopped {
				t.pause(project, request, open)
			}
			state := Failed
			switch {
			case stopped:
				state = Unfinished
			case errors.Is(err, ErrUnfinished) && !broken && full:
				state = Unfinished
			case errors.Is(err, ErrUnfinished) && !broken:
				state = NotAsked
			}
			for _, item := range open {
				item.state, item.problem = state, redact.Text(err.Error()) // a provider may repeat the key that it refuses
			}
			return cost, err
		}
		open = t.checkAll(project, request, open, reply.Answers, span)
		broke := budget-cost < LeastBudget
		switch {
		case len(open) == 0:
			return cost, nil
		case attempt == attempts, broke && most:
			return cost, t.giveUp(project, request, open)
		case broke:
			return cost, nil // the rest waits for a run with more money for it
		}
		question = question.again(open)
	}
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
func (t *Triager) checkAll(project *Project, request Request, open []*topic, replies []Answer, span *traces.Span) []*topic {
	var left []*topic
	for _, item := range open {
		answer, err := t.checked(project, request, item, replies, span)
		if err != nil {
			item.refused = err.Error()
			left = append(left, item)
			continue
		}
		item.answer, item.fresh = &answer, true // it is saved after the second look
	}
	return left
}

// giveUp is not sure about what the agent could not prove. It returns an error
// when an earlier answer stays instead.
func (t *Triager) giveUp(project *Project, request Request, open []*topic) (err error) {
	for _, item := range open {
		if t.stays(project, request, item) {
			err = errors.New("the agent could not prove its new answer, so what was known before stays")
			continue
		}
		reason := redact.Text(tidy("The agent's answer did not pass Mendwire's checks: " + item.refused)) // it may quote the agent
		answer := Answer{Verdict: NotSure, Reach: ReachUnknown, Reason: report.Shorten(strings.TrimRight(reason, ".")+".", maxReason)}
		t.complete(&answer, request, item)
		item.answer = &answer
		t.save(request.Repository, item, answer)
	}
	return err
}

// pause remembers that the agent did not finish.
func (t *Triager) pause(project *Project, request Request, open []*topic) {
	for _, item := range open {
		if t.stays(project, request, item) {
			continue
		}
		entry := Answer{Verdict: NotSure}
		t.complete(&entry, request, item)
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
func (t *Triager) checked(project *Project, request Request, item *topic, replies []Answer, span *traces.Span) (Answer, error) {
	step := span.Child(traces.Work, checks+item.finding.Advisory.ID)
	if index := item.among(replies); index >= 0 {
		step.Set(traces.Given, replies[index])
	}
	answer, err := t.check(project, request, item, replies)
	if err == nil {
		step.Set(traces.CameOut, answer)
	}
	step.End(err)
	return answer, err
}

func (t *Triager) check(project *Project, request Request, item *topic, replies []Answer) (Answer, error) {
	index := item.among(replies)
	if index < 0 {
		return Answer{}, fmt.Errorf("there is no answer about %s", item.finding.Advisory.ID)
	}
	answer := replies[index]
	answer.Reason = tidy(answer.Reason)
	answer.Reach = cmp.Or(answer.Reach, ReachUnknown)
	t.complete(&answer, request, item)
	if t.Unchecked {
		return answer, nil
	}
	return project.verify(answer, item.text(), item.files())
}

// among returns the place of the answer about a topic, or -1.
func (i *topic) among(replies []Answer) int {
	return slices.IndexFunc(replies, func(a Answer) bool { return a.Vulnerability == i.finding.Advisory.ID })
}

// complete fills in what the agent does not decide, and what it left out about
// the regions.
func (t *Triager) complete(answer *Answer, request Request, item *topic) {
	answer.Exposure = answer.CheckedExposure(request.Regions)
	component := item.finding.Component
	answer.Vulnerability, answer.Ecosystem, answer.Package = item.finding.Advisory.ID, component.Ecosystem, component.Name
	answer.Versions, answer.Basis, answer.Model, answer.Asked = item.versions, item.basis, t.Model, t.Now().UTC().Truncate(time.Second)
	answer.Unfinished, answer.Second = false, nil
}

func (t *Triager) save(repository string, item *topic, answer Answer) {
	if t.Memory != nil {
		t.Memory.SaveAnswer(item.key(repository), answer)
	}
}
