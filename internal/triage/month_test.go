package triage

import (
	"fmt"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/spend"
)

func TestQuestionsKeepToTheMoneyOfTheMonth(t *testing.T) {
	t.Parallel()
	now := time.Now()
	for name, test := range map[string]struct {
		allowance spend.Allowance
		cost      float64
		answers   int
		left      float64
	}{
		"no limit":                         {spend.Allowance{Unlimited: true}, 0.5, 4, 0},
		"enough for all":                   {spend.Allowance{USD: 5, Usual: 5}, 0.5, 4, 3},
		"enough for two":                   {spend.Allowance{USD: 1.1, Usual: 1.1}, 0.5, 2, 0.1},
		"the rest is for urgent ones":      {spend.Allowance{USD: 3}, 0.5, 1, 2.5},
		"used up":                          {spend.Allowance{Spent: 50}, 0.5, 0, 0},
		"nobody knows how much there is":   {spend.Allowance{Missing: true}, 0.5, 0, 0},
		"cheap ones fit one after another": {spend.Allowance{USD: 1, Usual: 1}, 0.1, 4, 0.6},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var findings []model.Finding
			for i := range 4 {
				findings = append(findings, finding(fmt.Sprintf("package-%d", i), "CVE-1"))
			}
			findings[3].Advisory.Severity = model.SeverityCritical
			asker := &fakeAsker{answer: good, cost: test.cost}
			target := triager(asker, nil, &now)
			target.Budget.Purse = spend.NewPurse(test.allowance)
			result, err := target.Run(t.Context(), Request{Dir: checkout(t), Findings: findings})
			if err != nil || len(result.Answers) != test.answers || result.Waiting != 4-test.answers {
				t.Errorf("%d answers and %d waiting, want %d answers: %v", len(result.Answers), result.Waiting, test.answers, err)
			}
			if test.answers == 1 && result.Answers[0].Package != "package-3" {
				t.Errorf("the money for urgent ones went to %s", result.Answers[0].Package)
			}
			purse := target.Budget.Purse
			if purse.Limited() && (test.left > 0 && !purse.Has(test.left-0.001, true) || purse.Has(test.left+0.001, true)) {
				t.Errorf("not $%v are left", test.left)
			}
			if told := len(purse.Notes(100)) > 0; told != (purse.Limited() && test.answers < 4) {
				t.Errorf("notes = %q", purse.Notes(100))
			}
		})
	}
}

// Less than a question may cost is no reason to leave the vulnerability alone for
// a week: the agent never had its chance.
func TestAQuestionWithLittleMoneyIsAskedAgain(t *testing.T) {
	t.Parallel()
	now := time.Now()
	memory := &fakeMemory{saved: map[string]Answer{}}
	target := triager(&fakeAsker{cost: 1, err: ErrUnfinished}, memory, &now)
	target.Budget.Purse = spend.NewPurse(spend.Allowance{USD: 0.5, Usual: 0.5})
	result, err := target.Run(t.Context(), Request{Dir: checkout(t), Findings: []model.Finding{finding("starlette", "CVE-1")}})
	if err != nil || result.Waiting != 1 || len(memory.saved) != 0 {
		t.Errorf("%+v, %v, saved %v", result, err, memory.saved)
	}
}

func TestWhatCannotWaitForTheNextMonth(t *testing.T) {
	t.Parallel()
	critical, attacked, tool := finding("a", "CVE-1"), finding("b", "CVE-2"), finding("c", "CVE-3")
	critical.Advisory.Severity = model.SeverityCritical
	attacked.Advisory.Severity, attacked.Advisory.Briefing = model.SeverityMedium, "https://cloudflare.test"
	tool.Advisory.Severity, tool.Component.Scope = model.SeverityCritical, model.ScopeDevelopment
	for name, test := range map[string]struct {
		finding model.Finding
		want    bool
	}{
		"a high one": {finding("d", "CVE-4"), false}, "a critical one": {critical, true}, "one that attackers use": {attacked, true}, "a critical one in a tool": {tool, false},
	} {
		if got := Pressing(test.finding); got != test.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// Shares and other work pay from the money of the month as well, and only once.
func TestSharesKeepToTheMoneyOfTheMonth(t *testing.T) {
	t.Parallel()
	budget := NewBudget(5)
	budget.Purse = spend.NewPurse(spend.Allowance{USD: 2, Usual: 1.2})
	if !near(budget.Left(), 1.2) {
		t.Errorf("$%.2f are left at the start", budget.Left())
	}
	budget.Spend(0.05, 0.5, func(float64) float64 { return 0.1 })
	share := budget.Share(3)
	amount := share.take(false)
	if amount != 1 || !near(budget.Left(), 0.1) {
		t.Errorf("a question gets $%.2f and leaves $%.2f", amount, budget.Left())
	}
	share.settle(amount, 0.9)
	if amount := share.take(false); amount != 0 {
		t.Errorf("the rest is for urgent ones, but another question gets $%.2f", amount)
	}
	if budget.Spend(0.25, 0.5, func(float64) float64 { return 0 }) {
		t.Error("other work got what is kept for urgent questions")
	}
	if amount := share.take(true); !near(amount, 1) {
		t.Errorf("an urgent question gets $%.2f", amount)
	}
}
