package triage

import (
	"errors"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/yezz123/mendwire/internal/gittest"
	"github.com/yezz123/mendwire/internal/model"
)

// near compares dollars, which do not add up exactly.
func near(a, b float64) bool { return a-b < 0.001 && b-a < 0.001 }

func TestAShareKeepsToBothLimits(t *testing.T) {
	t.Parallel()
	whole := NewBudget(1.5)
	small, large := whole.Share(0.6), whole.Share(5)
	if amount := small.take(false); !near(amount, 0.6) || !near(whole.Left(), 0.9) || small.Left() != 0 {
		t.Errorf("a small share gives $%.2f and leaves $%.2f", amount, whole.Left())
	}
	small.settle(0.6, 0.1)
	if !near(small.Left(), 0.5) || !near(whole.Left(), 1.4) {
		t.Errorf("$%.2f is left of the share and $%.2f of all", small.Left(), whole.Left())
	}
	amount := large.take(false)
	large.settle(amount, 1)
	if amount != 1 || !near(whole.Left(), 0.4) {
		t.Errorf("a large share gives $%.2f and leaves $%.2f", amount, whole.Left())
	}
	// Of the $4 in the share, only $0.40 are really there.
	if amount := large.take(false); !near(amount, 0.4) || !near(large.Left(), 3.6) {
		t.Errorf("the large share gives $%.2f and has $%.2f left", amount, large.Left())
	}
	large.settle(0.4, 0.4)
	if amount := small.take(false); amount != 0 || !near(small.Left(), 0.5) {
		t.Errorf("nothing is left, but the small share gives $%.2f", amount)
	}
	// Whether a question rests depends on what any run could give it.
	if small.Most() != whole.Most() || whole.Most() != 1 {
		t.Errorf("a question can get $%.2f in a share, and $%.2f in the run", small.Most(), whole.Most())
	}
}

func TestAShareWaitsForWhatOthersDoNotSpend(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		whole := NewBudget(1.2)
		first, second := whole.Share(1.2), whole.Share(1.2)
		amount := first.take(false)
		go func() {
			time.Sleep(time.Minute)
			first.settle(amount, 0.1)
		}()
		if got := second.take(false); got != 1 {
			t.Errorf("the second question gets $%.2f", got)
		}
	})
}

func TestOtherWorkSharesTheMoney(t *testing.T) {
	t.Parallel()
	budget := NewBudget(1)
	var got float64
	if !budget.Spend(0.05, 0.5, func(dollars float64) float64 { got = dollars; return 0.2 }) || got != 0.5 || !near(budget.Left(), 0.8) {
		t.Errorf("the work gets $%.2f and leaves $%.2f", got, budget.Left())
	}
	amount := budget.take(false)
	if budget.Spend(0.05, 0.5, func(float64) float64 { t.Error("it ran without money"); return 0 }) {
		t.Error("a question has all the money, but other work could spend some")
	}
	budget.settle(amount, 0)
	func() {
		defer func() { _ = recover() }()
		budget.Spend(0.05, 0.5, func(float64) float64 { panic("nobody thought of this") })
	}()
	if !near(budget.Left(), 0.3) { // nobody knows what it cost before it crashed
		t.Errorf("after a crash, $%.2f is left", budget.Left())
	}
}

// A run can ask about a part of the findings, and about the others later. What is
// known already stays in every answer.
func TestSomeFindingsCanWaitForAnotherRequest(t *testing.T) {
	t.Parallel()
	now := time.Now()
	asker := &fakeAsker{answer: good, cost: 0.1}
	target := triager(asker, &fakeMemory{saved: map[string]Answer{}}, &now)
	request := Request{Repository: "acme/web", Dir: checkout(t), Findings: []model.Finding{finding("starlette", "CVE-1"), finding("flask", "CVE-2")}}
	for i, tt := range []struct {
		only             func(model.Finding) bool
		asked            int
		answers, waiting int
	}{
		{func(model.Finding) bool { return false }, 0, 0, 2},
		{func(found model.Finding) bool { return found.Component.Name == "flask" }, 1, 1, 1},
		{func(model.Finding) bool { return false }, 1, 1, 1},
		{nil, 2, 2, 0},
	} {
		request.Only = tt.only
		result, err := target.Run(t.Context(), request)
		if err != nil || len(asker.asked) != tt.asked || len(result.Answers) != tt.answers || result.Waiting != tt.waiting || len(result.Problems) != 0 {
			t.Errorf("request %d: %d questions, %+v, %v", i+1, len(asker.asked), result, err)
		}
		open := 0
		for _, outcome := range result.Outcomes {
			if outcome.State == NotAsked && outcome.Problem == "" {
				open++
			}
		}
		if open != tt.waiting {
			t.Errorf("request %d: %d vulnerabilities are open, want %d", i+1, open, tt.waiting)
		}
	}
}

func TestSomePlacesCanWaitForAnotherRequest(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	gittest.Write(t, dir, "shop.py", shop)
	first, second := inShop("a", 5, model.SeverityHigh), inShop("b", 10, model.SeverityLow)
	asker := &fakeJudge{answer: map[string]Judgement{
		"opengrep/a": proves(Real, 4, `number = request.args["number"]`), "opengrep/b": proves(Harmless, 8, "if column not in SORTABLE:"),
	}}
	judge := &Judge{Asker: asker, Budget: NewBudget(5), Memory: judgements{}, Now: time.Now}
	request := CodeRequest{Dir: dir, Found: []model.Weakness{first, second}, Only: func(found model.Weakness) bool { return found.Severity >= model.SeverityHigh }}
	got, err := judge.Run(t.Context(), request)
	if err != nil || len(asker.asked) != 1 || len(got.Judgements) != 1 || !slices.Equal(got.Open, []model.Weakness{second}) || got.Waiting != 1 {
		t.Errorf("%d questions, %+v, %v", len(asker.asked), got, err)
	}
	request.Only = nil
	if got, err = judge.Run(t.Context(), request); err != nil || len(asker.asked) != 2 || len(got.Judgements) != 2 || len(got.Open) != 0 {
		t.Errorf("then %d questions, %+v, %v", len(asker.asked), got, err)
	}
}

// Without a memory, a later request knows nothing about the earlier one.
func TestResultsOfSeveralRequestsAddUp(t *testing.T) {
	t.Parallel()
	now := time.Now()
	asker := &fakeAsker{answer: good, cost: 0.1}
	target := triager(askerFunc(func(question Question, budget float64) (Reply, error) {
		if question.Package == "django" {
			return Reply{CostUSD: 0.2}, errors.New("overloaded")
		}
		return asker.Ask(t.Context(), "", question, budget)
	}), nil, &now)
	request := Request{Dir: checkout(t), Findings: []model.Finding{finding("starlette", "CVE-1"), finding("flask", "CVE-2"), finding("django", "CVE-3")}}
	var all Result
	for _, name := range []string{"django", "flask", "starlette"} {
		request.Only = func(found model.Finding) bool { return found.Component.Name == name }
		result, err := target.Run(t.Context(), request)
		if err != nil {
			t.Fatal(err)
		}
		all = all.With(result)
	}
	if len(all.Answers) != 2 || all.Waiting != 1 || !near(all.CostUSD, 0.4) || !slices.Equal(all.Problems, []string{"django: overloaded"}) {
		t.Errorf("together: %+v", all)
	}
	for _, outcome := range all.Outcomes {
		if want := map[string]State{"django": Failed}[outcome.Package]; want != "" && outcome.State != want {
			t.Errorf("%s ended as %s", outcome.Package, outcome.State)
		}
	}
	if again := all.With(Result{Problems: []string{"it could not look", "django: overloaded"}}); len(again.Answers) != 2 || again.Waiting != 1 || len(again.Problems) != 2 {
		t.Errorf("after a request that failed: %+v", again)
	}

	dir := t.TempDir()
	gittest.Write(t, dir, "shop.py", shop)
	judge := &Judge{Asker: &fakeJudge{cost: 0.1, answer: map[string]Judgement{
		"opengrep/a": proves(Real, 4, `number = request.args["number"]`), "opengrep/b": proves(Harmless, 8, "if column not in SORTABLE:"),
	}}, Budget: NewBudget(5), Now: time.Now}
	var judged Judged
	for _, rule := range []string{"a", "b"} {
		result, err := judge.Run(t.Context(), CodeRequest{
			Dir: dir, Found: []model.Weakness{inShop("a", 5, model.SeverityHigh), inShop("b", 10, model.SeverityLow), inShop("c", 10, model.SeverityLow)},
			Only: func(found model.Weakness) bool { return found.Rule == rule },
		})
		if err != nil {
			t.Fatal(err)
		}
		judged = judged.With(result)
	}
	if judged = judged.With(Judged{}); len(judged.Judgements) != 2 || judged.Waiting != 1 || len(judged.Open) != 1 || !near(judged.CostUSD, 0.2) {
		t.Errorf("together: %+v", judged)
	}
}

// With too little money for all questions, chance must not decide who gets it.
func TestTheFirstQuestionGetsTheMoney(t *testing.T) {
	t.Parallel()
	for range 200 {
		budget := NewBudget(2.2) // enough for two questions of three
		turns := budget.inTurn(3)
		take := func(i int) float64 { return turns.take(i, true, false) }
		var amounts [3]float64
		var group sync.WaitGroup
		for i := range amounts {
			group.Go(func() {
				if amounts[i] = take(i); amounts[i] > 0 {
					budget.settle(amounts[i], amounts[i])
				}
			})
		}
		group.Wait()
		if amounts != [3]float64{1, 1, 0} {
			t.Fatalf("the questions got %v", amounts)
		}
	}
}
