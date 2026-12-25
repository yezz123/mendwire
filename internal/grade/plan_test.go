package grade

import (
	"math"
	"strings"
	"testing"
)

func TestAPlanResultFromOutsideIsChecked(t *testing.T) {
	t.Parallel()
	good := PlanResult{
		Model: "maker/m", Repeat: 1, MoneyUSD: 2, Questions: 6, Affected: 2, PlanUSD: 0.05,
		Usual: Order{Asked: 2.5, Found: 0.5, CostUSD: 2}, Lead: Order{Asked: 3, Found: 2, CostUSD: 2},
	}
	if err := good.check(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*PlanResult){
		"no model":          func(p *PlanResult) { p.Model = "" },
		"no repeat":         func(p *PlanResult) { p.Repeat = 0 },
		"a negative count":  func(p *PlanResult) { p.Affected = -1 },
		"too many affected": func(p *PlanResult) { p.Affected = 7 },
		"money from nobody": func(p *PlanResult) { p.PlanUSD = -1 },
		"no number":         func(p *PlanResult) { p.Usual.Asked = math.NaN() },
		"too many asked":    func(p *PlanResult) { p.Lead.Asked = 7 },
		"too many found":    func(p *PlanResult) { p.Usual.Found = 3 },
	} {
		changed := good
		change(&changed)
		results := Results{Kind: KindWeekly, Plans: []PlanResult{changed}}
		if err := results.validate(); err == nil || !strings.Contains(err.Error(), "the plan of") {
			t.Errorf("%s: %v", name, err)
		}
	}
	good.Model = "a|b\n# c"
	var page strings.Builder
	if writePlans(&page, []PlanResult{good}); strings.Contains(page.String(), "a|b") || strings.Contains(page.String(), "\n# c") {
		t.Errorf("the name of a model changes the page:\n%s", page.String())
	}
}
