package agent

import (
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

// Models names the models that can plan. The next one takes over when a provider
// fails.
func (p *Planner) Models() []string { return p.Config.PlanModels() }

// Ready explains why nothing can plan, or returns nil.
func (p *Planner) Ready() error { return p.alone().readyAll(p.Models()) }

// CanUse says why a single model cannot plan, or returns nil.
func (p *Planner) CanUse(name string) error { return p.alone().ready(name) }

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
		models: p.Models(), dir: dir, subject: "all repositories", skill: skills.Plan, data: offer, blind: true,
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
	reply.Model, reply.Notes = result.Model, result.Notes
	return reply, result.CostUSD, err
}

const planForm = `{"type":"object","required":["why","jobs","left_out"],"properties":{` +
	`"why":{"type":"string"},` +
	`"jobs":{"type":"array","items":{"type":"object","required":["job","usd","why","look_again"],"properties":{` +
	`"job":{"type":"integer"},"usd":{"type":"number"},"why":{"type":"string"},"look_again":{"type":"boolean"}}}},` +
	`"left_out":{"type":"array","items":{"type":"object","required":["job","why"],"properties":{` +
	`"job":{"type":"integer"},"why":{"type":"string"}}}}}}`
