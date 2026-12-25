package pipeline

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/agent"
	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/gittest"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/plan"
	"github.com/yezz123/mendwire/internal/scan"
	"github.com/yezz123/mendwire/internal/source"
	"github.com/yezz123/mendwire/internal/spend"
	"github.com/yezz123/mendwire/internal/triage"
)

// byName is a source that knows how bad each package is. Attackers use those whose
// name begins with "hot".
type byName struct{}

func (byName) Name() string { return "names" }

func (byName) Find(_ context.Context, components []model.Component) (source.Result, error) {
	var result source.Result
	for _, component := range components {
		if component.Version != "1.0.0" {
			continue
		}
		advisory := model.Advisory{ID: "CVE-" + component.Name, Summary: "Bad " + component.Name + "()", Severity: model.SeverityMedium}
		switch name, _, _ := strings.Cut(component.Name, "-"); name {
		case "bad":
			advisory.Severity = model.SeverityCritical
		case "hot":
			advisory.Exploited = &model.Exploited{}
		}
		result.Matches = append(result.Matches, source.Match{Component: component, Fixed: "2.0.0", Advisory: advisory})
	}
	return result, nil
}

// asking answers every question for 40 cents, and remembers the order.
type asking struct {
	mu    sync.Mutex
	asked []string // the repository and the package
	then  func(name string)
}

func (a *asking) Ask(_ context.Context, _ string, question triage.Question, _ float64) (triage.Reply, error) {
	name := question.Repository + " " + question.Package
	a.mu.Lock()
	a.asked = append(a.asked, name)
	a.mu.Unlock()
	if a.then != nil {
		a.then(name)
	}
	reply := triage.Reply{CostUSD: 0.4}
	for _, vulnerability := range question.Vulnerabilities {
		reply.Answers = append(reply.Answers, triage.Answer{
			Vulnerability: vulnerability.ID, Verdict: triage.Affected, Reach: triage.ReachEasy, Reason: "The page uses it for everyone.",
			Proof: []triage.Proof{{File: "code.txt", Line: 1, Text: "uses ui 1"}},
		})
	}
	return reply, nil
}

// planning is a lead that does what a test says.
type planning struct {
	offers []plan.Offer
	plan   func(offer plan.Offer) (plan.Reply, error)
}

func (*planning) Models() []string { return []string{"test/lead", "test/backup"} }

func (p *planning) Plan(_ context.Context, offer plan.Offer, _ float64) (plan.Reply, float64, error) {
	p.offers = append(p.offers, offer)
	reply, err := p.plan(offer)
	if err == nil {
		err = reply.Check(offer)
	}
	return reply, 0.1, err
}

// numbers finds jobs by what a test calls them, such as "acme/web questions serious".
func numbers(t *testing.T, offer plan.Offer) func(names ...string) []plan.Choice {
	return func(names ...string) []plan.Choice {
		t.Helper()
		var choices []plan.Choice
		for _, name := range names {
			index := slices.IndexFunc(offer.Jobs, func(job plan.Offered) bool {
				return strings.TrimSpace(fmt.Sprint(job.Repository, " ", job.Kind, " ", job.Part)) == name
			})
			if index < 0 {
				t.Errorf("the lead cannot choose %q in %+v", name, offer.Jobs)
				continue
			}
			choices = append(choices, plan.Choice{Number: offer.Jobs[index].Number, USD: 1, Why: "Because of " + name + "."})
		}
		return choices
	}
}

// locked is a lock file with some packages.
func locked(version string, names ...string) string {
	var parts []string
	for _, name := range names {
		parts = append(parts, `"node_modules/`+name+`":{"version":"`+version+`"}`)
	}
	return `{"packages":{` + strings.Join(parts, ",") + `}}` + "\n"
}

// led is a run on some projects, one job at a time.
type led struct {
	uses    map[string][]string // the packages of each project
	money   float64
	change  func(*config.Config)
	adjust  func(*Pipeline)
	claude  func(dir string) (string, error)
	planner Planner
}

func (r led) run(t *testing.T, asker triage.Asker) bundle.Bundle {
	t.Helper()
	result, err := r.start(t, t.Context(), asker)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func (r led) start(t *testing.T, ctx context.Context, asker triage.Asker) (bundle.Bundle, error) { //nolint:revive // t comes first in a test
	t.Helper()
	cfg := config.Default()
	cfg.Mode, cfg.Triage.Mode, cfg.Limits.Parallel, cfg.FailOn = config.ModeReport, config.TriageLead, 1, "medium"
	cfg.Plan.Enabled, cfg.Triage.MaxBudgetUSD = true, r.money
	origins := map[string]string{}
	for _, name := range slices.Sorted(maps.Keys(r.uses)) {
		cfg.Repositories = append(cfg.Repositories, config.Repository{Name: name, Test: []string{alwaysPasses}})
		origins[name] = gittest.Repository(t, map[string]string{"package-lock.json": locked("1.0.0", r.uses[name]...), "code.txt": "uses ui 1\n"})
	}
	if r.change != nil {
		r.change(&cfg)
	}
	npm := func(dir string) (string, error) {
		data, err := os.ReadFile(filepath.Join(dir, "package-lock.json"))
		gittest.Write(t, dir, "package-lock.json", strings.ReplaceAll(string(data), "1.0.0", "2.0.0"))
		return "", err
	}
	fake := &tools{claude: r.claude, npm: npm}
	pipeline := &Pipeline{
		Config: cfg, Engine: &scan.Engine{Sources: []source.Source{byName{}}}, Runner: fake,
		Agent:    &agent.Agent{Config: cfg, Runner: fake, Getenv: func(string) string { return "test" }},
		Triager:  &triage.Triager{Asker: asker, Budget: triage.NewBudget(r.money), Now: time.Now},
		CloneURL: func(name string) string { return origins[name] },
		Log:      slog.New(slog.NewTextHandler(t.Output(), nil)),
	}
	if r.planner != nil {
		pipeline.Planner = r.planner
	}
	if r.adjust != nil {
		r.adjust(pipeline)
	}
	dir := t.TempDir()
	_, failure := pipeline.Run(ctx, dir)
	result, err := bundle.Read(dir)
	if err != nil {
		t.Fatal(err)
	}
	return result, failure
}

func steps(record *plan.Record) string {
	var lines []string
	for _, step := range record.Steps {
		job := strings.TrimSpace(fmt.Sprint(step.Repository, " ", step.Kind, " ", step.Part))
		lines = append(lines, fmt.Sprint(job, ": ", step.By, ", ", step.State))
	}
	return strings.Join(lines, "\n")
}

var twoProjects = map[string][]string{"acme/api": {"bad-1", "ui-1"}, "acme/web": {"bad-2", "ui-2"}}

func TestTheRunFollowsThePlan(t *testing.T) {
	t.Parallel()
	asker := &asking{}
	planner := &planning{plan: func(offer plan.Offer) (plan.Reply, error) {
		named := numbers(t, offer)
		return plan.Reply{Why: "The shop is public.", Jobs: named("acme/web questions serious", "acme/web questions rest"), LeftOut: named("acme/api questions rest")}, nil
	}}
	result := led{uses: twoProjects, money: 2, planner: planner}.run(t, asker)
	if got, want := strings.Join(asker.asked, ", "), "acme/web bad-2, acme/web ui-2, acme/api bad-1"; got != want {
		t.Errorf("the questions were %s, want %s", got, want)
	}
	record := result.Plan
	want := "acme/web questions serious: lead, done\nacme/web questions rest: lead, done\nacme/api questions serious: usual, done\nacme/api questions rest: lead, left out"
	if got := steps(record); got != want {
		t.Errorf("the plan is\n%s\nwant\n%s", got, want)
	}
	if record.Why != "The shop is public." || record.Model != "test/lead" || record.CostUSD != 0.1 || record.Steps[0].Result != "affected: 1" || record.Steps[0].CostUSD != 0.4 {
		t.Errorf("record = %+v", record)
	}
	if got := result.CostUSD(); got < 1.299 || got > 1.301 {
		t.Errorf("the run cost $%v, want 1.30 with the plan", got)
	}
	if left := result.Repositories[0].Triage; left.Waiting != 1 {
		t.Errorf("the question that was left out does not wait: %+v", left)
	}
}

// The rule of the issue: a plan never moves what attackers use already.
func TestWhatAttackersUseComesBeforeThePlan(t *testing.T) {
	t.Parallel()
	asker := &asking{}
	planner := &planning{plan: func(offer plan.Offer) (plan.Reply, error) {
		if got := strings.Join(asker.asked, ", "); got != "acme/web hot-1" {
			t.Errorf("before the plan, the questions were %q", got)
		}
		var all []plan.Choice
		for _, job := range offer.Jobs {
			if job.Part == plan.Attacked || slices.ContainsFunc(job.Findings, func(finding plan.Finding) bool { return finding.Package == "hot-1" }) {
				t.Errorf("the lead can choose %+v", job)
			}
			all = append(all, plan.Choice{Number: job.Number, Why: "No."})
		}
		return plan.Reply{LeftOut: all}, nil
	}}
	uses := map[string][]string{"acme/api": {"bad-1", "ui-1"}, "acme/web": {"hot-1", "bad-2", "ui-2"}}
	result := led{uses: uses, money: 2, planner: planner, change: func(cfg *config.Config) { cfg.Mode = config.ModePullRequest }}.run(t, asker)
	got := steps(result.Plan)
	if !strings.HasPrefix(got, "acme/web questions attacked: rule, done\nacme/web updates attacked: rule, done\n") || len(asker.asked) != 1 {
		t.Errorf("after the questions %q, the plan is\n%s", asker.asked, got)
	}
	if fixes := result.Repositories[1].Fixes; len(fixes) == 0 || fixes[0].Plan.Name != "hot-1" || fixes[0].Patch == "" {
		t.Errorf("updates = %+v", fixes)
	}
	// A plan can only leave out what costs money.
	if fixes := result.Repositories[0].Fixes; len(fixes) != 2 || fixes[0].Patch == "" || !strings.Contains(got, "acme/api updates: lead, left out") {
		t.Errorf("the updates of the other project are %+v in\n%s", fixes, got)
	}
}

// A lead that fails must not cost anybody a result.
func TestWithoutAPlanTheRunWorksAsUsual(t *testing.T) {
	t.Parallel()
	usual := &asking{}
	want := led{uses: twoProjects, money: 2}.run(t, usual)
	slices.Sort(usual.asked)
	broken := func(reply plan.Reply, err error) *planning {
		return &planning{plan: func(plan.Offer) (plan.Reply, error) { return reply, err }}
	}
	for name, tt := range map[string]struct {
		planner *planning
		money   float64
		note    string
		asked   int
	}{
		"the model is down":       {broken(plan.Reply{}, errors.New("overloaded")), 2, "overloaded", 4},
		"it names an unknown job": {broken(plan.Reply{Jobs: []plan.Choice{{Number: 99}}}, nil), 2, "there is no job 99", 4},
		"it says nothing":         {broken(plan.Reply{}, nil), 2, "the plan has no jobs", 4},
		"it crashes":              {&planning{plan: func(plan.Offer) (plan.Reply, error) { panic("nobody thought of this") }}, 2.4, "a crash of Mendwire", 4},
		"there is too little":     {broken(plan.Reply{}, nil), 0.04, "too little money was left for it", 0},
		"there is money for all":  {broken(plan.Reply{}, nil), 5, "There was enough money for everything", 4},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			asker := &asking{}
			got := led{uses: twoProjects, money: tt.money, planner: tt.planner}.run(t, asker)
			slices.Sort(asker.asked) // questions of one project can run at the same time
			if len(asker.asked) != tt.asked || tt.asked > 0 && !slices.Equal(asker.asked, usual.asked) {
				t.Errorf("the questions were %q, want %d of %q", asker.asked, tt.asked, usual.asked)
			}
			if !strings.Contains(got.Plan.Note, tt.note) || strings.Contains(steps(got.Plan), "lead") {
				t.Errorf("the note is %q in\n%s", got.Plan.Note, steps(got.Plan))
			}
			if len(got.Repositories) != len(want.Repositories) || got.Repositories[0].Error != "" {
				t.Errorf("repositories = %+v", got.Repositories)
			}
		})
	}
}

func TestAProjectWithoutWorkNeedsNoPlan(t *testing.T) {
	t.Parallel()
	planner := &planning{plan: func(plan.Offer) (plan.Reply, error) { return plan.Reply{}, errors.New("nobody should ask") }}
	uses := map[string][]string{"acme/api": nil, "acme/web": nil}
	if got := (led{uses: uses, money: 5, planner: planner}).run(t, &asking{}); got.Plan != nil || len(planner.offers) != 0 {
		t.Errorf("the plan is %+v after %d offers", got.Plan, len(planner.offers))
	}
}

func TestTheLeadChangesItsPlan(t *testing.T) {
	t.Parallel()
	asker := &asking{}
	planner := &planning{}
	planner.plan = func(offer plan.Offer) (plan.Reply, error) {
		named := numbers(t, offer)
		if len(planner.offers) == 1 {
			first := named("acme/api questions serious")
			first[0].LookAgain = true
			return plan.Reply{Why: "First the bad one.", Jobs: first, LeftOut: named("acme/api questions rest", "acme/web questions rest", "acme/web questions serious")}, nil
		}
		if len(offer.Done) != 1 || offer.Done[0].Result != "done. affected: 1" || offer.Done[0].Repository != "acme/api" {
			t.Errorf("the lead hears %+v", offer.Done)
		}
		if !offer.Jobs[0].LeftOut {
			t.Errorf("the lead does not see what it left out: %+v", offer.Jobs)
		}
		return plan.Reply{Jobs: named("acme/web questions serious")}, nil
	}
	result := led{uses: twoProjects, money: 2, planner: planner}.run(t, asker)
	if got, want := strings.Join(asker.asked, ", "), "acme/api bad-1, acme/web bad-2"; got != want {
		t.Errorf("the questions were %s, want %s", got, want)
	}
	if result.Plan.Changes != 1 || result.Plan.CostUSD != 0.2 || result.Plan.Why != "First the bad one." {
		t.Errorf("record = %+v", result.Plan)
	}
}

// Without an end, a lead that always wants to look again would use all the money.
func TestTheLeadLooksOnlySoOften(t *testing.T) {
	t.Parallel()
	uses := map[string][]string{}
	for i := range 2 * maxLooks {
		uses[fmt.Sprintf("acme/app-%02d", i)] = []string{"bad-1"}
	}
	planner := &planning{plan: func(offer plan.Offer) (plan.Reply, error) {
		var all []plan.Choice
		for _, job := range offer.Jobs {
			all = append(all, plan.Choice{Number: job.Number, USD: 1, LookAgain: true})
		}
		return plan.Reply{Jobs: all}, nil
	}}
	asker := &asking{}
	led{uses: uses, money: 15, planner: planner, change: func(cfg *config.Config) { cfg.Plan.MaxBudgetUSD, cfg.Limits.Parallel = 5, 4 }}.run(t, asker)
	if len(planner.offers) != maxLooks || len(asker.asked) != len(uses) {
		t.Errorf("the lead planned %d times for %d questions", len(planner.offers), len(asker.asked))
	}
}

func TestAJobKeepsToItsShare(t *testing.T) {
	t.Parallel()
	asker := &asking{}
	planner := &planning{plan: func(offer plan.Offer) (plan.Reply, error) {
		named := numbers(t, offer)
		if offer.MoneyUSD != 2.5 || offer.Jobs[0].EachUSD != 1 || offer.Jobs[0].MostUSD != 2.5 || offer.Jobs[0].Waiting != 4 {
			t.Errorf("the lead sees $%v and %+v", offer.MoneyUSD, offer.Jobs[0])
		}
		jobs := named("acme/web questions serious", "acme/api questions serious")
		jobs[0].USD = 0.1 // nobody can answer a question with that
		return plan.Reply{Jobs: jobs}, nil
	}}
	uses := map[string][]string{"acme/api": {"bad-1", "bad-2", "bad-3", "bad-4"}, "acme/web": {"bad-1", "bad-2", "bad-3", "bad-4"}}
	result := led{uses: uses, money: 3, planner: planner}.run(t, asker)
	limits := []float64{result.Plan.Steps[0].LimitUSD, result.Plan.Steps[1].LimitUSD}
	if got := strings.Join(asker.asked, ", "); got != "acme/web bad-1, acme/web bad-2, acme/api bad-1, acme/api bad-2" || limits[0] != 1 || limits[1] != 1 {
		t.Errorf("with the limits %v, the questions were %s", limits, got)
	}
	if got := result.Plan.Steps[0].Result; got != "affected: 2, no answer: 2" {
		t.Errorf("the result is %q", got)
	}
}

// The plan is paid for as well.
func TestAStoppedRunGoesOnWithItsPlan(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		change func(*Memory)
		plans  int
	}{
		"soon after":    {func(*Memory) {}, 1},
		"days later":    {func(memory *Memory) { memory.now = func() time.Time { return time.Now().Add(planAge) } }, 2},
		"with new jobs": {func(memory *Memory) { memory.state.Plan.Jobs = memory.state.Plan.Jobs[:1] }, 2},
		"when it is bad": {func(memory *Memory) {
			memory.state.Plan.Jobs = append(memory.state.Plan.Jobs, memory.state.Plan.Jobs...)
		}, 2},
		"another model": {func(memory *Memory) { memory.state.Plan.Model = "test/other" }, 2},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx, stop := context.WithCancel(t.Context())
			path := filepath.Join(t.TempDir(), "memory.json")
			planner := &planning{plan: func(offer plan.Offer) (plan.Reply, error) {
				named := numbers(t, offer)
				jobs := []string{"acme/web questions rest", "acme/api questions rest"}
				if len(offer.Jobs) == 4 {
					jobs = append([]string{"acme/web questions serious"}, jobs...)
				}
				return plan.Reply{Why: "The shop is public.", Jobs: named(jobs...), LeftOut: named("acme/api questions serious")}, nil
			}}
			asker := &asking{then: func(string) { stop() }}
			memory := LoadMemory(path)
			run := led{uses: twoProjects, money: 2.2, planner: planner, adjust: func(p *Pipeline) { p.Memory, p.Triager.Memory = memory, memory }}
			first, err := run.start(t, ctx, asker)
			if !errors.Is(err, context.Canceled) || !strings.Contains(steps(first.Plan), "acme/web questions rest: lead, stopped") {
				t.Fatalf("%v, the plan is\n%s", err, steps(first.Plan))
			}
			for _, repository := range first.Repositories {
				if repository.Error == "" {
					t.Errorf("%s does not say that the run was stopped", repository.Name)
				}
			}
			memory = LoadMemory(path)
			tt.change(memory)
			second := run.run(t, asker)
			if len(planner.offers) != tt.plans {
				t.Errorf("the lead planned %d times, want %d", len(planner.offers), tt.plans)
			}
			if got, want := strings.Join(asker.asked, ", "), "acme/web bad-2, acme/web ui-2, acme/api ui-1"; got != want && tt.plans == 1 {
				t.Errorf("the questions were %s, want %s", got, want)
			}
			if tt.plans == 1 && (second.Plan.Began.IsZero() || second.Plan.Why != "The shop is public." || second.Plan.CostUSD != 0) {
				t.Errorf("record = %+v", second.Plan)
			}
			if LoadMemory(path).plan() != nil {
				t.Error("the plan is still saved, but the run is over")
			}
		})
	}
}

// The agent repairs an update only when the plan gives it money.
func TestAPlanCanSaveTheMoneyOfRepairs(t *testing.T) {
	t.Parallel()
	for name, wants := range map[string]bool{"with money": true, "without": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			started := 0
			planner := &planning{plan: func(offer plan.Offer) (plan.Reply, error) {
				named := numbers(t, offer)
				updates := named("acme/web updates")
				updates[0].USD = 0.2
				if wants {
					return plan.Reply{Jobs: updates}, nil
				}
				return plan.Reply{LeftOut: updates}, nil
			}}
			result := led{
				uses: map[string][]string{"acme/api": {"bad-1", "bad-3"}, "acme/web": {"bad-2"}}, money: 2, planner: planner,
				change: func(cfg *config.Config) {
					cfg.Mode, cfg.Agent.Enabled = config.ModePullRequest, true
					cfg.Repositories[1].Test = []string{needsNewCode}
				},
				claude: func(dir string) (string, error) {
					started++
					gittest.Write(t, dir, "code.txt", "uses ui 2\n")
					return `{"subtype":"success","result":"Moved.","total_cost_usd":0.25}`, nil
				},
			}.run(t, &asking{})
			fixes := result.Repositories[1].Fixes
			if len(fixes) != 1 || fixes[0].Patch == "" || started != map[bool]int{true: 1, false: 0}[wants] {
				t.Fatalf("the agent started %d times: %+v", started, fixes)
			}
			index := slices.IndexFunc(result.Plan.Steps, func(step plan.Step) bool { return step.Repository == "acme/web" && step.Kind == plan.Updates })
			step := result.Plan.Steps[index]
			want := plan.Step{Job: step.Job, By: plan.ByLead, State: plan.LeftOut, Why: "Because of acme/web updates.", Result: "ready: 1"}
			if wants { // a repair gets its whole money, or does not begin
				want.State, want.LimitUSD, want.CostUSD, want.Result = plan.Finished, config.Default().Agent.MaxBudgetUSD, 0.25, "ready: 1, with changes by the agent: 1"
			}
			if step != want {
				t.Errorf("step = %+v, want %+v", step, want)
			}
		})
	}
}

func TestAPlanWithAProjectThatFails(t *testing.T) {
	t.Parallel()
	planner := &planning{plan: func(offer plan.Offer) (plan.Reply, error) {
		return plan.Reply{Jobs: numbers(t, offer)("acme/web questions rest")}, nil
	}}
	result := led{uses: twoProjects, money: 1.2, planner: planner, adjust: func(p *Pipeline) {
		clone := p.CloneURL
		p.CloneURL = func(name string) string {
			if name == "acme/api" {
				return filepath.Join(t.TempDir(), "gone")
			}
			return clone(name)
		}
	}}.run(t, &asking{})
	if result.Repositories[0].Error == "" || result.Repositories[1].Error != "" || len(result.Repositories[1].Triage.Answers) == 0 {
		t.Errorf("repositories = %+v", result.Repositories)
	}
}

// Whatever a lead answers, no job gets lost, and what a project needs first stays
// first.
func TestAPlanLosesNoJob(t *testing.T) {
	t.Parallel()
	random := rand.New(rand.NewPCG(1, 2))
	for range 500 {
		l := &lead{Pipeline: &Pipeline{Config: config.Default(), Triager: &triage.Triager{Budget: triage.NewBudget(5)}}, used: map[*visit]int{}}
		for range 1 + random.IntN(4) {
			visit := &visit{pipeline: l.Pipeline, worker: &worker{pipeline: l.Pipeline}}
			for _, kind := range []plan.Kind{plan.Questions, plan.Questions, plan.Code, plan.Updates, plan.Workarounds, plan.Repairs} {
				l.steps = append(l.steps, &step{Kind: kind, visit: visit, waiting: 1, free: true, started: random.IntN(5) == 0})
			}
		}
		before := slices.Clone(l.steps)
		choices := l.choices()
		_, offered := l.offer(choices)
		var reply plan.Reply
		for _, index := range random.Perm(len(choices)) {
			choice := plan.Choice{Number: index + 1, USD: random.Float64() * 10}
			switch random.IntN(3) {
			case 0:
				reply.Jobs = append(reply.Jobs, choice)
			case 1:
				reply.LeftOut = append(reply.LeftOut, choice)
			}
		}
		l.apply(reply, offered)
		seen := map[*step]bool{}
		stage := map[*visit]int{}
		for _, s := range l.steps {
			seen[s] = true
			if s.waits() {
				if s.Kind.Stage() < stage[s.visit] {
					t.Fatalf("%s comes too late", s.Kind)
				}
				stage[s.visit] = s.Kind.Stage()
			}
		}
		if len(l.steps) != len(before) || len(seen) != len(before) {
			t.Fatalf("%d jobs became %d", len(before), len(l.steps))
		}
	}
}

func TestALongPlanOffersTheMostUrgent(t *testing.T) {
	t.Parallel()
	l := &lead{Pipeline: &Pipeline{Config: config.Default(), Triager: &triage.Triager{Budget: triage.NewBudget(5)}}, used: map[*visit]int{}}
	for i := range maxOffered + 20 {
		part := plan.Rest
		if i > maxOffered {
			part = plan.Serious
		}
		l.steps = append(l.steps, &step{Repository: fmt.Sprint("acme/", i), Kind: plan.Questions, Part: part, visit: &visit{pipeline: l.Pipeline}, waiting: 1})
	}
	offer, _ := l.offer(l.steps)
	last := offer.Jobs[len(offer.Jobs)-1]
	if len(offer.Jobs) != maxOffered || last.Part != plan.Serious || last.Number != maxOffered || offer.Jobs[0].Repository != "acme/0" {
		t.Errorf("%d jobs, and the last one is %+v", len(offer.Jobs), last)
	}
}

// A plan pays from the money of the month too, and hears how much that is.
func TestAPlanKeepsToTheMoneyOfTheMonth(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		allowance spend.Allowance
		offers    int
		month     float64
	}{
		"no limit": {spend.Allowance{Unlimited: true}, 1, -1}, "some": {spend.Allowance{USD: 1, Usual: 1}, 1, 0.5}, "only for urgent ones": {spend.Allowance{USD: 1}, 0, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			purse := spend.NewPurse(tt.allowance)
			planner := &planning{}
			planner.plan = func(offer plan.Offer) (plan.Reply, error) {
				named := numbers(t, offer)
				return plan.Reply{Why: "As it is.", Jobs: named("acme/api questions serious", "acme/web questions serious", "acme/api questions rest", "acme/web questions rest")}, nil
			}
			result := led{uses: twoProjects, money: 3, planner: planner, adjust: func(p *Pipeline) { p.Triager.Budget.Purse = purse }}.run(t, &asking{})
			if len(planner.offers) != tt.offers {
				t.Fatalf("%d plans, %+v", len(planner.offers), result.Plan)
			}
			if tt.offers == 0 {
				if !strings.Contains(result.Plan.Note, "too little money was left for it") {
					t.Errorf("note = %q", result.Plan.Note)
				}
				return
			}
			switch month := planner.offers[0].MonthUSD; {
			case month == nil && tt.month >= 0, month != nil && (tt.month < 0 || *month != tt.month || planner.offers[0].MoneyUSD != tt.month):
				t.Errorf("the lead hears %v of the month and $%.2f", month, planner.offers[0].MoneyUSD)
			}
		})
	}
}

func TestThePlanSaysWhichModelMadeIt(t *testing.T) {
	t.Parallel()
	planner := &planning{}
	planner.plan = func(offer plan.Offer) (plan.Reply, error) {
		named := numbers(t, offer)
		return plan.Reply{
			Why: "As it is.", Model: "test/backup", Notes: []string{"test/lead could not be used: it is down"},
			Jobs: named("acme/api questions serious", "acme/web questions serious", "acme/api questions rest", "acme/web questions rest"),
		}, nil
	}
	got := led{uses: twoProjects, money: 3, planner: planner}.run(t, &asking{}).Plan
	if got.Model != "test/backup" || got.Note != "test/lead could not be used: it is down." {
		t.Errorf("%s planned, and the note is %q", got.Model, got.Note)
	}
}
