package eval

import (
	"math"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/grade"
	"github.com/yezz123/mendwire/internal/triage"
)

// orders sets up a shop with two vulnerabilities that affect it, and a tool with
// none. Each answer costs $0.80, and a run has money for two.
func orders(t *testing.T) *central {
	t.Helper()
	c := newCentral(t, armSingle)
	c.cfg.Eval.Plan, c.cfg.Triage.MaxBudgetUSD = true, 1.7
	c.model.cost = 0.4
	c.repository("acme/tool", shop, "Only staff can reach it.",
		question("t1", "alpha-lib", triage.NotAffected), question("t2", "beta-lib", triage.NotAffected), question("t3", "gamma-lib", triage.NotAffected))
	c.repository("acme/shop", shop, "Everybody can reach it.",
		question("s1", "alpha-lib", triage.Affected), question("s2", "beta-lib", triage.Affected), question("s3", "gamma-lib", triage.NotAffected))
	c.script(func(id, _ string) string {
		if id == "ADV-s1" || id == "ADV-s2" {
			return `"answer":"affected","reach":"easy","proof":[{"file":"app.py","line":4,"text":"alpha_lib.render(text)"}]`
		}
		return `"answer":"not affected","reach":"unknown","proof":[{"search":"weak_call"}]`
	})
	return c
}

// The answers are paid for once, and only the plan costs something more.
func TestThePlanAgainstTheUsualOrder(t *testing.T) {
	t.Parallel()
	c := orders(t)
	c.model.plan = `{"why":"Everybody can reach the shop.","jobs":[{"job":2,"usd":2,"why":"Everybody can reach it.","look_again":false}],"left_out":[{"job":1,"why":"Only staff can reach it."}]}`
	results := c.run(Weekly)
	if len(results.Plans) != 1 {
		t.Fatalf("plans = %+v", results.Plans)
	}
	got := results.Plans[0]
	if got.Questions != 6 || got.Affected != 2 || got.NoPlan || got.PlanUSD != 0.01 || got.MoneyUSD != 1.7 {
		t.Errorf("result = %+v", got)
	}
	// With the tool first, the usual order finds nothing, and with the shop first both.
	if got.Usual.Found != 1 || got.Usual.Asked != 2 || got.Lead.Found != 2 || got.Lead.Asked != 2 || math.Abs(got.Lead.CostUSD-1.61) > 0.001 {
		t.Errorf("usual %+v, lead %+v", got.Usual, got.Lead)
	}
	if requests := len(c.model.bodies); requests != 6*2+1 {
		t.Errorf("the model got %d requests", requests)
	}
	page := grade.Markdown(results)
	if !strings.Contains(page, "| test/m | 1 | $1.70 | 2.0/6 | 2/6 | 1.0/2 | 2/2 | $0.01 |") {
		t.Errorf("the report says:\n%s", page)
	}
	for _, name := range []string{"alpha-lib", "ADV-", "Everybody can reach"} {
		if strings.Contains(page, name) {
			t.Errorf("the report names %q", name)
		}
	}
}

func TestAnEvalWithoutAPlan(t *testing.T) {
	t.Parallel()
	c := orders(t)
	c.model.plan = `{"why":"","jobs":[{"job":9}],"left_out":[]}`
	results := c.run(Weekly)
	if len(results.Plans) != 1 || !results.Plans[0].NoPlan || results.Plans[0].PlanUSD == 0 || !strings.Contains(grade.Markdown(results), "no plan") {
		t.Errorf("a lead that fails: %+v", results.Plans)
	}
	c = orders(t)
	c.cfg.Triage.MaxBudgetUSD = 20
	if results = c.run(Weekly); len(results.Plans) != 1 || !results.Plans[0].NoPlan || results.Plans[0].PlanUSD != 0 || results.Plans[0].Lead.Found != 2 {
		t.Errorf("with enough money for everything: %+v", results.Plans)
	}
	c = orders(t)
	c.cfg.Eval.Plan = false
	if results = c.run(Weekly); len(results.Plans) != 0 {
		t.Errorf("nobody asked for a comparison: %+v", results.Plans)
	}
	c = orders(t)
	c.cfg.Eval.MaxBudgetUSD.Weekly = 3
	if results = c.run(Weekly); len(results.Plans) != 0 {
		t.Errorf("not every question was asked: %+v", results.Plans)
	}
}
