package pipeline

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/yezz123/mendwire/internal/parallel"
	"github.com/yezz123/mendwire/internal/plan"
	"github.com/yezz123/mendwire/internal/steer"
	"github.com/yezz123/mendwire/internal/triage"
)

const (
	// leastPlan is what a plan usually needs, in dollars.
	leastPlan = 0.05
	// maxLooks is how often the lead can plan in one run.
	maxLooks = 10
	// planAge is how long the plan of a run that was stopped still counts.
	planAge = 24 * time.Hour
	// maxOffered is how many jobs the lead can choose from. The others keep the
	// usual order.
	maxOffered = 150
	maxShown   = 5    // findings of one job
	maxName    = 100  // characters of the name of a package or a rule
	maxNotes   = 1500 // characters of what people wrote about one project
)

// Planner makes the plan of a run. It returns the cost also when it fails.
type Planner interface {
	// Models names those that can plan, the usual one first.
	Models() []string
	Plan(ctx context.Context, offer plan.Offer, budgetUSD float64) (reply plan.Reply, costUSD float64, err error)
}

// lead does the work on all projects in the order of a plan.
type lead struct {
	*Pipeline
	visits []*visit
	finish func(i int, stopped bool) // ends the work on a project

	mu      sync.Mutex
	changed *sync.Cond // some step has ended, or the plan is another one
	record  plan.Record
	steps   []*step
	busy    map[*visit]bool // a step of the project is running
	over    map[*visit]bool
	used    map[*visit]int // how often the agent has started
	turns   int            // how many steps have started
	looks   int            // how often the lead has planned
	wanted  bool           // whether it wants to look again
	asking  bool           // whether it does so now
	heard   int            // how many hints of a person it knows
}

// planned checks all projects first. Then it does the work that needs an agent, or
// that changes something, in the order of a plan. What attackers already use is done
// before anybody asks for the plan. Without a plan, the order is the usual one.
func (p *Pipeline) planned(ctx context.Context, visits []*visit, finish func(i int, stopped bool)) *plan.Record {
	l := &lead{Pipeline: p, visits: visits, finish: finish, busy: map[*visit]bool{}, over: map[*visit]bool{}, used: map[*visit]int{}}
	l.changed = sync.NewCond(&l.mu)
	p.Steer.Listen(l.hear)
	defer p.Steer.Listen(nil)
	_ = parallel.Run(ctx, len(visits), p.Config.Limits.Parallel, func(ctx context.Context, i int) error {
		_ = visits[i].do(func() error { return visits[i].begin(ctx) })
		return nil // failures are recorded per repository
	})
	for _, visit := range visits {
		l.steps = append(l.steps, visit.steps()...)
	}
	l.close(ctx) // most projects need no more than that

	l.work(ctx, func(s *step) bool { return s.By == plan.ByRule })
	if ctx.Err() == nil && slices.ContainsFunc(l.steps, (*step).waits) {
		l.look(ctx)
	}
	l.work(ctx, func(*step) bool { return true })
	return l.end(ctx)
}

// hear lets the lead look at its plan again after the next job, because a person has
// told it something.
func (l *lead) hear() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.wanted = true
}

// end finishes what is left, and returns what became of the plan.
func (l *lead) end(ctx context.Context) *plan.Record {
	l.close(ctx)
	for i, visit := range l.visits { // only those that somebody stopped are left
		if !l.over[visit] {
			l.finish(i, true)
		}
	}
	if ctx.Err() == nil {
		l.Memory.keepPlan(nil) // the next run needs a new one
	}
	for _, s := range l.steps {
		if s.State == "" {
			s.State = plan.Stopped
		}
	}
	slices.SortStableFunc(l.steps, func(a, b *step) int { return cmp.Compare(a.rank(), b.rank()) })
	for _, s := range l.steps {
		if s.waiting > 0 || s.Result != "" {
			l.record.Steps = append(l.record.Steps, s.Step)
		}
	}
	switch more := len(l.record.Steps) - plan.MaxSteps; {
	case more > 0:
		l.record.Steps = l.record.Steps[:plan.MaxSteps]
		l.record.Note = strings.TrimSpace(fmt.Sprintf("%s The plan had %d more jobs.", l.record.Note, more))
	case len(l.record.Steps) == 0:
		return nil
	}
	return &l.record
}

// work does the steps that mine covers, a few at the same time.
func (l *lead) work(ctx context.Context, mine func(*step) bool) {
	atOnce := l.Config.Limits.Parallel
	_ = parallel.Run(ctx, atOnce, atOnce, func(ctx context.Context, _ int) error {
		for s := l.next(ctx, mine); s != nil; s = l.next(ctx, mine) {
			var next outlook
			err := s.visit.do(func() error {
				err := s.visit.take(ctx, s)
				next = s.visit.outlook()
				return err
			})
			l.save()
			l.ended(ctx, s, next, err)
			l.close(ctx)
		}
		return nil
	})
}

// next returns the first step that can start, and waits when all of them have to.
// It returns nil when nothing is left.
func (l *lead) next(ctx context.Context, mine func(*step) bool) *step {
	l.mu.Lock()
	defer l.mu.Unlock()
	for ctx.Err() == nil {
		later := l.mayChange()
		for _, s := range l.steps {
			if !s.waits() || !mine(s) {
				continue
			}
			if l.busy[s.visit] {
				later = true
				continue
			}
			l.turns++
			s.started, s.turn, l.busy[s.visit] = true, l.turns, true
			return s
		}
		if !later {
			return nil
		}
		l.changed.Wait()
	}
	return nil
}

// ended writes down how a step ended and what is left in its project. Then it lets
// the lead change its plan, if the lead wanted to know the result.
func (l *lead) ended(ctx context.Context, s *step, left outlook, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.used[s.visit] = left.runs
	for _, other := range l.steps {
		if other.visit != s.visit || other.started || other.By == plan.ByRule || err != nil {
			continue
		}
		switch other.Kind {
		case plan.Updates:
			other.waiting, other.findings = left.updates.waiting, left.updates.findings
		case plan.Workarounds:
			other.waiting, other.findings = left.workarounds.waiting, left.workarounds.findings
		case plan.Repairs:
			other.waiting, other.findings = left.repairs.waiting, left.repairs.findings
		default: // the questions of a project change nothing about its other questions
		}
	}
	switch {
	case ctx.Err() != nil:
		s.State = plan.Stopped
	case err != nil:
		s.State, s.Result = plan.Failed, plan.Line(err.Error(), maxResult)
	case s.unpaid:
		s.State = plan.LeftOut
	default:
		s.State = plan.Finished
	}
	s.ended = true
	delete(l.busy, s.visit)
	l.changed.Broadcast()
	for l.wanted = l.wanted || s.asked; l.wanted && !l.asking && l.canLook(ctx); {
		l.wanted, l.asking = false, true
		l.mu.Unlock()
		l.look(ctx)
		l.mu.Lock()
		l.asking = false
		l.changed.Broadcast()
	}
}

const (
	maxResult = 300 // characters of what came of a job
	maxNote   = 800 // characters of what a person has to know about the plan
)

// canLook reports whether there is a plan that the lead could change.
func (l *lead) canLook(ctx context.Context) bool {
	return ctx.Err() == nil && (l.looks < maxLooks || len(l.Steer.Hints()) > l.heard) && len(l.choices()) > 0
}

// mayChange reports whether a job that was left out can still come back.
func (l *lead) mayChange() bool {
	return l.asking || slices.ContainsFunc(l.steps, func(s *step) bool {
		return s.asked && !s.ended && s.State != plan.LeftOut && l.looks < maxLooks || s.started && !s.ended && l.Steer.Person()
	})
}

// choices returns the steps that the lead can decide about.
func (l *lead) choices() []*step {
	return slices.DeleteFunc(slices.Clone(l.steps), func(s *step) bool { return s.started || s.By == plan.ByRule || l.over[s.visit] })
}

// close finishes the projects that need no more work, because their checkouts take
// room on the disk.
func (l *lead) close(ctx context.Context) {
	for i, visit := range l.visits {
		if l.isOver(ctx, visit) {
			l.finish(i, false)
		}
	}
}

func (l *lead) isOver(ctx context.Context, visit *visit) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	back := l.mayChange() || l.Steer.Person() && slices.ContainsFunc(l.steps, (*step).waits) // a job that was left out may come back
	open := func(s *step) bool {
		return s.visit == visit && (s.waits() || s.State == plan.Stopped || s.State == plan.LeftOut && !s.ended && back)
	}
	if l.over[visit] || l.busy[visit] || !visit.surveyed && ctx.Err() != nil || slices.ContainsFunc(l.steps, open) {
		return false
	}
	l.over[visit] = true
	return true
}

// look lets the lead make a plan, or change the one that there is. When that fails,
// everything stays as it is.
func (l *lead) look(ctx context.Context) {
	l.mu.Lock()
	first := l.looks == 0
	choices := l.choices()
	l.looks++
	hints := l.Steer.Hints()
	if first && (l.resume(choices) || !l.needed(choices) && len(hints) == 0) {
		l.mu.Unlock()
		return
	}
	offer, offered := l.offer(choices)
	offer.PersonSays, l.record.Hints, l.heard, l.wanted = hints, hints, len(hints), false
	money := l.Config.Plan.MaxBudgetUSD - l.record.CostUSD
	l.mu.Unlock()

	var reply plan.Reply
	var cost float64
	budget := l.Triager.Budget
	err := l.Steer.Allow(ctx, steer.Job{Kind: steer.Plan, MostUSD: l.Config.Plan.MaxBudgetUSD})
	if err != nil {
		money = 0
	} else {
		err = errors.New("too little money was left for it")
	}
	budget.Spend(leastPlan, money, func(dollars float64) float64 {
		offer.MoneyUSD = budget.Left()
		month := budget.Purse.Left()
		if budget.Purse.Limited() {
			offer.MonthUSD = &month
		}
		for i := range offer.Jobs {
			job := &offer.Jobs[i]
			switch {
			case job.Kind == plan.Access:
				left := l.Explorer.Judge.Budget.Left()
				offer.AccessUSD, job.MostUSD = &left, left
			case job.Kind.Changes():
				job.MostUSD = min(job.MostUSD, month)
			default:
				job.MostUSD = min(job.MostUSD, offer.MoneyUSD)
			}
		}
		cost = dollars // if it crashes, nobody knows better
		err = l.survive("the plan", func() (err error) {
			reply, cost, err = l.Planner.Plan(ctx, offer, dollars)
			return err
		})
		return cost
	})

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.record.CostUSD += cost; cost > 0 {
		l.record.Model = cmp.Or(reply.Model, l.Planner.Models()[0])
	}
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		what := "There is no plan, so the run worked in its usual order"
		if !first {
			what = "The lead could not change its plan, so the plan stayed"
		}
		l.record.Note = plan.Line(what+": "+err.Error(), maxResult)
		l.looks = maxLooks
		l.Log.Warn("the lead has no plan", "error", l.record.Note)
		return
	}
	if left := len(choices) - len(offered); first && left > 0 {
		l.record.Note = fmt.Sprintf("The lead could choose from %d jobs. The other %d kept the usual order.", len(offered), left)
	}
	if !first {
		l.record.Changes++
	}
	for _, note := range reply.Notes {
		if !strings.Contains(l.record.Note, note) {
			l.record.Note = plan.Line(l.record.Note+" "+note+".", maxNote)
		}
	}
	l.record.Model, l.record.Why = cmp.Or(reply.Model, l.Planner.Models()[0]), cmp.Or(reply.Why, l.record.Why)
	l.apply(reply, offered)
	l.Memory.keepPlan(l.saved())
	l.save()
}

// needed reports whether a plan can change anything. With enough money for every
// question nothing has to wait, and a plan would only cost some of it. Nobody knows
// what it costs to look for missing access checks, so two projects may not both get
// enough for that.
func (l *lead) needed(choices []*step) bool {
	questions, explorations := 0, 0
	for _, s := range choices {
		if s.Kind == plan.Access {
			explorations++
		} else if !s.Kind.Changes() {
			questions += s.waiting
		}
	}
	switch {
	case len(choices) < 2:
		l.record.Note = "Only one job was left, so nobody had to make a plan."
	case explorations < 2 && float64(questions)*l.Triager.Budget.Most() <= l.Triager.Budget.Left():
		l.record.Note = "There was enough money for everything, so nobody had to make a plan."
	default:
		return true
	}
	return false
}

// offer describes the jobs that the lead can choose, and returns them by their
// numbers.
func (l *lead) offer(choices []*step) (plan.Offer, map[int]*step) {
	offer := plan.Offer{AtOnce: l.Config.Limits.Parallel, Organization: plan.Line(l.Config.Organization.Facts, maxNotes)}
	offered := map[int]*step{}
	if len(choices) > maxOffered { // what is least urgent stays out
		choices = slices.Clone(choices)
		order := map[*step]int{}
		for i, s := range choices {
			order[s] = i
		}
		rank := func(s *step) int {
			if s.Part == plan.Rest {
				return 1
			}
			return 0
		}
		slices.SortStableFunc(choices, func(a, b *step) int { return rank(a) - rank(b) })
		choices = choices[:maxOffered]
		slices.SortFunc(choices, func(a, b *step) int { return order[a] - order[b] })
	}
	seen := map[*visit]bool{}
	for i, s := range choices {
		offered[i+1] = s
		job := plan.Offered{
			Number: i + 1, Repository: s.Repository, Kind: s.Kind, Part: s.Part,
			Waiting: s.waiting, Findings: s.findings, LeftOut: s.State == plan.LeftOut || s.unpaid,
		}
		job.EachUSD, job.MostUSD = l.prices(s)
		offer.Jobs = append(offer.Jobs, job)
		if !seen[s.visit] {
			seen[s.visit] = true
			offer.Projects = append(offer.Projects, plan.Project{
				Name: s.Repository, Notes: plan.Line(s.visit.repository.Facts, maxNotes), Public: s.visit.public(),
			})
		}
	}
	for _, s := range l.steps {
		if s.ended && (s.waiting > 0 || s.Result != "") {
			offer.Done = append(offer.Done, plan.Done{Repository: s.Repository, Kind: s.Kind, Part: s.Part, Result: string(s.State) + ". " + s.Result, CostUSD: s.CostUSD})
		}
	}
	return offer, offered
}

// prices returns what one question or repair of a job can cost, and what all of them
// can cost together.
func (l *lead) prices(s *step) (each, most float64) {
	if s.Kind == plan.Access {
		budget := l.Explorer.Judge.Budget
		return budget.Most(), budget.Left()
	}
	if !s.Kind.Changes() {
		each = l.Triager.Budget.Most()
		return each, each * float64(s.waiting)
	}
	if s.visit.worker.agentReady() {
		each = l.Config.Agent.MaxBudgetUSD
	}
	most = each * float64(max(0, l.Config.Limits.AgentRuns-l.used[s.visit]))
	if s.Kind == plan.Repairs { // the test is no use without the change
		each *= codeSteps
	}
	return each, most
}

// apply puts the steps in the order that the lead wants. What it does not name keeps
// its place behind the others. Updates cost no money of a model, so a plan can only
// take the agent away from them.
func (l *lead) apply(reply plan.Reply, offered map[int]*step) {
	var chosen, last []*step
	named := map[*step]bool{}
	for _, choice := range reply.Jobs {
		s := offered[choice.Number]
		if named[s] = true; s.started { // while the lead was thinking
			continue
		}
		each, most := l.prices(s)
		s.By, s.State, s.Why, s.asked = plan.ByLead, "", choice.Why, choice.LookAgain
		s.LimitUSD, s.free, s.unpaid = max(each, min(choice.USD, most)), false, false
		if s.Kind.Changes() { // no repair begins with less than its whole money
			s.LimitUSD = wholes(s.LimitUSD, each)
		}
		chosen = append(chosen, s)
	}
	for _, choice := range reply.LeftOut {
		s := offered[choice.Number]
		if named[s] = true; s.started {
			continue
		}
		s.By, s.Why, s.asked, s.LimitUSD, s.free = plan.ByLead, choice.Why, false, 0, false
		if s.unpaid = s.Kind.Changes(); s.unpaid {
			last = append(last, s)
		} else {
			s.State = plan.LeftOut
		}
	}
	var order []*step
	for _, s := range l.steps {
		if s.started || s.State == plan.LeftOut {
			order = append(order, s)
		} else if !named[s] {
			chosen = append(chosen, s)
		}
	}
	l.steps = slices.Concat(order, inTurn(slices.Concat(chosen, last)))
}

// wholes rounds an amount up to a multiple of another one.
func wholes(dollars, each float64) float64 {
	if each == 0 {
		return 0
	}
	return math.Ceil(dollars/each-1e-9) * each
}

// inTurn keeps the places of each project, but fills them in the order in which its
// jobs need each other.
func inTurn(steps []*step) []*step {
	places := map[*visit][]*step{}
	for _, s := range steps {
		places[s.visit] = append(places[s.visit], s)
	}
	for _, its := range places {
		slices.SortStableFunc(its, func(a, b *step) int { return a.Kind.Stage() - b.Kind.Stage() })
	}
	ordered := make([]*step, 0, len(steps))
	for _, s := range steps {
		ordered = append(ordered, places[s.visit][0])
		places[s.visit] = places[s.visit][1:]
	}
	return ordered
}

// savedPlan is the plan of a run, for the next one when this one is stopped.
type savedPlan struct {
	Made  time.Time   `json:"made"`
	Model string      `json:"model"`
	Why   string      `json:"why,omitempty"`
	Jobs  []savedStep `json:"jobs"`
}

type savedStep struct {
	plan.Job
	By        plan.By `json:"by"`
	Why       string  `json:"why,omitempty"`
	LimitUSD  float64 `json:"limit_usd,omitempty"`
	LeftOut   bool    `json:"left_out,omitempty"`
	LookAgain bool    `json:"look_again,omitempty"`
}

func (l *lead) saved() *savedPlan {
	saved := &savedPlan{Made: l.record.Began, Model: l.record.Model, Why: l.record.Why}
	if saved.Made.IsZero() {
		saved.Made = l.Memory.time()
	}
	for _, s := range l.steps {
		if s.By != plan.ByRule {
			saved.Jobs = append(saved.Jobs, savedStep{s.Job, s.By, s.Why, s.LimitUSD, s.unpaid || s.State == plan.LeftOut, s.asked})
		}
	}
	return saved
}

// resume goes on with the plan of a run that was stopped, if it knows all the jobs
// that are left. Nobody pays for a plan twice then.
func (l *lead) resume(choices []*step) bool {
	saved := l.Memory.plan()
	if saved == nil || !slices.Contains(l.Planner.Models(), saved.Model) {
		return false
	}
	reply, offered := plan.Reply{Why: saved.Why}, map[int]*step{}
	for i, s := range choices {
		offered[i+1] = s
		if !slices.ContainsFunc(saved.Jobs, func(known savedStep) bool { return known.Job == s.Job }) {
			return false
		}
	}
	for _, known := range saved.Jobs {
		index := slices.IndexFunc(choices, func(s *step) bool { return s.Job == known.Job })
		if index < 0 || known.By != plan.ByLead {
			continue // it is done, or has its usual place
		}
		choice := plan.Choice{Number: index + 1, USD: known.LimitUSD, Why: known.Why, LookAgain: known.LookAgain}
		if known.LeftOut {
			reply.LeftOut = append(reply.LeftOut, choice)
		} else {
			reply.Jobs = append(reply.Jobs, choice)
		}
	}
	offer := plan.Offer{}
	for number := range offered {
		offer.Jobs = append(offer.Jobs, plan.Offered{Number: number})
	}
	if len(reply.Jobs)+len(reply.LeftOut) > 0 && reply.Check(offer) != nil { // the file can be damaged
		return false
	}
	l.record.Model, l.record.Why, l.record.Began = saved.Model, reply.Why, saved.Made
	l.apply(reply, offered)
	return true
}

// public reports whether somebody wrote down that a part of the project is open to
// everybody.
func (v *visit) public() bool {
	for _, region := range triage.RegionsOf(v.pipeline.Config, v.repository) {
		if slices.ContainsFunc(region.Deployments, func(entry triage.Deployment) bool { return entry.Public != nil && *entry.Public }) {
			return true
		}
	}
	return false
}
