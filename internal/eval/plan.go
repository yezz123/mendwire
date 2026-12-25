package eval

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/yezz123/mendwire/internal/agent"
	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/grade"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/pipeline"
	"github.com/yezz123/mendwire/internal/plan"
	"github.com/yezz123/mendwire/internal/triage"
)

// tape holds what the agent answered in the arm single. The same answers can then be
// asked for in another order, and cost nothing again.
type tape struct {
	projects []pipeline.Project
	asked    [][]grade.Question // of each project
	calls    map[string][]said
}

// said is one answer of the agent, with its cost.
type said struct {
	reply triage.Reply
	err   error
}

func nameOf(question triage.Question) string {
	names := []string{question.Repository, question.Ecosystem, question.Package}
	for _, item := range question.Vulnerabilities {
		names = append(names, item.ID)
	}
	return strings.Join(names, "\x00")
}

// recorder writes down what the agent says.
type recorder struct {
	triage.Asker
	mu    sync.Mutex
	calls map[string][]said
}

func (r *recorder) Ask(ctx context.Context, dir string, question triage.Question, budgetUSD float64) (triage.Reply, error) {
	reply, err := r.Asker.Ask(ctx, dir, question, budgetUSD)
	r.mu.Lock()
	defer r.mu.Unlock()
	saved := reply
	saved.Answers = slices.Clone(reply.Answers) // triage changes them
	r.calls[nameOf(question)] = append(r.calls[nameOf(question)], said{saved, err})
	return reply, err
}

// player says it again, at the same cost.
type player struct {
	mu    sync.Mutex
	calls map[string][]said
	next  map[string]int
}

func (p *player) Ask(_ context.Context, _ string, question triage.Question, budgetUSD float64) (triage.Reply, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	name := nameOf(question)
	at := p.next[name]
	if at >= len(p.calls[name]) {
		return triage.Reply{}, errors.New("nobody asked this before")
	}
	p.next[name]++
	saved := p.calls[name][at]
	if saved.reply.CostUSD > budgetUSD { // with less money it would not have come this far
		return triage.Reply{CostUSD: budgetUSD}, triage.ErrUnfinished
	}
	saved.reply.Answers = slices.Clone(saved.reply.Answers)
	return saved.reply, saved.err
}

// record keeps the answers of a call of the arm single for the comparison of the
// orders. Only questions about the project as it is count, because a run never sees
// the others.
func (s *run) record(modelName string, t *target, dir string, asked []grade.Question, found []model.Finding, heard *recorder) {
	saved := s.tapes[modelName]
	if saved == nil {
		saved = &tape{calls: map[string][]said{}}
		s.tapes[modelName] = saved
	}
	repository := config.Repository{Name: t.repository.Name, Facts: t.file.Notes}
	saved.projects = append(saved.projects, pipeline.Project{Repository: repository, Dir: dir, Findings: found})
	saved.asked = append(saved.asked, asked)
	maps.Copy(saved.calls, heard.calls)
}

// plans reports whether this run also compares the orders.
func (r Runner) plans() bool {
	return r.Config.Eval.Plan && r.Kind != Change && slices.Contains(r.arms(), armSingle)
}

func (r Runner) planner(modelName string) *agent.Planner {
	return &agent.Planner{Host: r.Host(r.configFor(modelName, armNamed(armSingle)), "", nil, nil)}
}

// payer lets a lead plan with the money of the eval, and passes on what it cost.
type payer struct {
	*agent.Planner
	budget *triage.Budget
	spent  float64
}

func (p *payer) Plan(ctx context.Context, offer plan.Offer, budgetUSD float64) (reply plan.Reply, costUSD float64, err error) {
	err = errors.New("the eval has too little money left for a plan")
	p.budget.Spend(min(budgetUSD, triage.LeastBudget), budgetUSD, func(dollars float64) float64 {
		reply, costUSD, err = p.Planner.Plan(ctx, offer, dollars)
		p.spent += costUSD
		return costUSD
	})
	return reply, costUSD, err
}

// comparePlans asks the questions of the arm single again, in the usual order and in
// the one of a lead. Both can spend what a run can. Only the plan costs money. It
// returns false when there is nothing to compare.
func (s *run) comparePlans(ctx context.Context, modelName string, repeat int) (grade.PlanResult, bool) {
	result := grade.PlanResult{Model: modelName, Repeat: repeat, MoneyUSD: s.Config.Triage.MaxBudgetUSD}
	saved := s.tapes[modelName]
	if saved == nil || s.halted(ctx) {
		return result, false
	}
	for _, asked := range saved.asked {
		result.Questions += len(asked)
		for _, q := range asked {
			if q.Label.Verdict == triage.Affected {
				result.Affected++
			}
		}
	}
	// The usual order says nothing about which repository matters most, so each of
	// them comes first once.
	for first := range saved.projects {
		found, _ := s.replay(ctx, saved, modelName, first, nil)
		order := saved.score(found, first)
		result.Usual.Asked += order.Asked / float64(len(saved.projects))
		result.Usual.Found += order.Found / float64(len(saved.projects))
		result.Usual.CostUSD += order.CostUSD / float64(len(saved.projects))
	}
	lead := &payer{Planner: s.planner(modelName), budget: s.budget}
	found, record := s.replay(ctx, saved, modelName, 0, lead)
	s.spent += lead.spent
	result.Lead, result.PlanUSD = saved.score(found, 0), lead.spent
	result.Lead.CostUSD += lead.spent
	result.NoPlan = record == nil || !slices.ContainsFunc(record.Steps, func(step plan.Step) bool { return step.By == plan.ByLead })
	if record != nil && result.NoPlan {
		s.log().Warn("the eval has no plan to compare", "model", modelName, "why", record.Note)
	}
	return result, ctx.Err() == nil
}

// turned returns a list that begins with another item.
func turned[T any](items []T, first int) []T {
	return slices.Concat(items[first:], items[:first])
}

// replay asks everything again, beginning with one of the projects.
func (s *run) replay(ctx context.Context, saved *tape, modelName string, first int, lead *payer) ([]bundle.Repository, *plan.Record) {
	cfg := s.configFor(modelName, armNamed(armSingle))
	cfg.Mode, cfg.Limits.Parallel = config.ModeReport, 1 // the answers come at once, so chance would decide who is first
	cfg.Organization.Facts = ""
	budget := triage.NewBudget(cfg.Triage.MaxBudgetUSD)
	if err := budget.LimitQuestion(cfg.Triage.MaxQuestionUSD); err != nil {
		return nil, nil // Run has checked it already
	}
	again := &pipeline.Pipeline{
		Config: cfg, Memory: pipeline.LoadMemory(""), Log: s.log(),
		Triager: &triage.Triager{
			Asker: &player{calls: saved.calls, next: map[string]int{}}, Models: cfg.Triage.Models(), BackupWhenNotSure: cfg.Triage.BackupWhenNotSure, Budget: budget,
			Details: frozen(slices.Concat(saved.asked...)), Now: s.now, // the answers are checked against the same texts
		},
	}
	if lead != nil {
		again.Planner = lead
	}
	return again.Ask(ctx, turned(saved.projects, first))
}

// score counts how far the money went.
func (t *tape) score(found []bundle.Repository, first int) grade.Order {
	var order grade.Order
	for i, questions := range turned(t.asked, first)[:len(found)] {
		order.CostUSD += found[i].Triage.CostUSD
		for _, q := range questions {
			outcome, known := outcomeOf(found[i].Triage.Outcomes, q)
			if !known || outcome.State == triage.NotAsked {
				continue
			}
			order.Asked++
			answer := answerOf(found[i].Triage.Answers, q)
			if q.Label.Verdict == triage.Affected && outcome.State == triage.Answered && answer != nil && answer.Verdict == triage.Affected {
				order.Found++
			}
		}
	}
	return order
}
