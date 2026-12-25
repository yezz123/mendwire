package agent

import (
	"cmp"
	"context"
	"encoding/json"
	"os"

	"github.com/yezz123/mendwire/internal/plan"
	"github.com/yezz123/mendwire/skills"
)

// Planner lets a model plan a whole run. It works alone, also when a team does the
// other work, and has no tool but the one that hands in the plan.
type Planner struct{ Host }

// alone returns the host without a team.
func (p *Planner) alone() Host {
	host := p.Host
	host.Config.Team.Enabled = false
	return host
}

// Model names the model that plans.
func (p *Planner) Model() string { return cmp.Or(p.Config.Plan.Model, p.Config.Triage.Model) }

// Ready explains why nothing can plan, or returns nil.
func (p *Planner) Ready() error { return p.alone().ready(p.Model()) }

// Plan asks for a plan. It returns the cost also when it fails.
func (p *Planner) Plan(ctx context.Context, offer plan.Offer, budgetUSD float64) (reply plan.Reply, costUSD float64, err error) {
	if err := p.Ready(); err != nil {
		return plan.Reply{}, 0, err
	}
	// A model that runs in Claude Code can always read files, so it gets a folder
	// without any.
	dir, err := os.MkdirTemp("", "mendwire-plan-")
	if err != nil {
		return plan.Reply{}, 0, err
	}
	defer os.RemoveAll(dir)
	result, err := p.alone().do(ctx, job{
		model: p.Model(), dir: dir, subject: "all repositories", skill: skills.Plan, data: offer, blind: true,
		budgetUSD: budgetUSD, timeout: p.Config.Plan.Timeout, schema: planForm,
		accept: func(answer json.RawMessage) error {
			reply = plan.Reply{}
			if err := json.Unmarshal(answer, &reply); err != nil {
				return err
			}
			return reply.Check(offer)
		},
	})
	if err != nil {
		reply = plan.Reply{}
	}
	return reply, result.CostUSD, err
}

const planForm = `{"type":"object","required":["why","jobs","left_out"],"properties":{` +
	`"why":{"type":"string"},` +
	`"jobs":{"type":"array","items":{"type":"object","required":["job","usd","why","look_again"],"properties":{` +
	`"job":{"type":"integer"},"usd":{"type":"number"},"why":{"type":"string"},"look_again":{"type":"boolean"}}}},` +
	`"left_out":{"type":"array","items":{"type":"object","required":["job","why"],"properties":{` +
	`"job":{"type":"integer"},"why":{"type":"string"}}}}}}`
