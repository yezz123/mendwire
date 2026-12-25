package grade

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// PlanResult compares two orders of the same questions, for the same money.
type PlanResult struct {
	Model  string `json:"model"`
	Repeat int    `json:"repeat"`
	// MoneyUSD is what each order could spend. For the lead, the plan is a part of it.
	MoneyUSD float64 `json:"money_usd"`
	// Questions counts those that the agent was asked before. Affected counts those
	// of them with the label "affected".
	Questions int `json:"questions"`
	Affected  int `json:"affected"`
	// Usual is the mean over the runs in which each repository was once the first.
	Usual Order `json:"usual"`
	Lead  Order `json:"lead"`
	// PlanUSD is what the lead itself cost.
	PlanUSD float64 `json:"plan_usd"`
	// NoPlan says that the lead made none, so that both orders are the usual one.
	NoPlan bool `json:"no_plan,omitempty"`
}

// Order is how far the money went in one order.
type Order struct {
	Asked float64 `json:"asked"`
	// Found counts the questions labelled "affected" that got this answer.
	Found   float64 `json:"found"`
	CostUSD float64 `json:"cost_usd"`
}

func (p PlanResult) check() error {
	if p.Model == "" || p.Repeat < 1 || notCount(p.Questions) || notCount(p.Affected) || p.Affected > p.Questions {
		return errors.New("it has no model, no repeat or impossible counts")
	}
	amounts := []float64{p.MoneyUSD, p.PlanUSD, p.Usual.CostUSD, p.Lead.CostUSD, p.Usual.Asked, p.Usual.Found, p.Lead.Asked, p.Lead.Found}
	if slices.ContainsFunc(amounts, notAmount) {
		return errors.New("a cost or a count is negative or not a number")
	}
	for _, order := range []Order{p.Usual, p.Lead} {
		if order.Asked > float64(p.Questions) || order.Found > float64(p.Affected) {
			return errors.New("an order has more answers than questions")
		}
	}
	return nil
}

func writePlans(b *strings.Builder, plans []PlanResult) {
	if len(plans) == 0 {
		return
	}
	b.WriteString("### The plan of a lead against the usual order\n\n" +
		"Both could spend the same money, and used the answers that the arm single had already paid for. " +
		"Found counts the questions labelled affected that got this answer. The usual order is the mean over runs that begin with another repository each.\n\n" +
		"| Model | Repeat | Money | Asked, usual | Asked, lead | Found, usual | Found, lead | The plan cost |\n| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
	for _, p := range plans {
		planned := fmt.Sprintf("$%.2f", p.PlanUSD)
		if p.NoPlan {
			planned += ", no plan"
		}
		fmt.Fprintf(b, "| %s | %d | $%.2f | %.1f/%d | %.0f/%d | %.1f/%d | %.0f/%d | %s |\n", cell(p.Model), p.Repeat, p.MoneyUSD,
			p.Usual.Asked, p.Questions, p.Lead.Asked, p.Questions, p.Usual.Found, p.Affected, p.Lead.Found, p.Affected, planned)
	}
	b.WriteString("\n")
}
