package config

import (
	"fmt"
	"slices"
	"strings"
)

// Mix is the name in eval.models for all models that triage uses together: the
// model with its backup, the one for the second look and the one of the helpers.
const Mix = "mix"

// Models returns who answers questions: the model, and after it those that take
// over.
func (t Triage) Models() []string { return inTurn(t.Model, t.Backup...) }

// SecondModels returns who doubts the answers. When the model for that cannot be
// used, those that answer questions do it.
func (t Triage) SecondModels() []string {
	if t.SecondLookModel == "" {
		return t.Models()
	}
	return inTurn(t.SecondLookModel, t.Models()...)
}

// Models returns who changes code, like Triage.Models.
func (a Agent) Models() []string { return inTurn(a.Model, a.Backup...) }

// PlanModels returns who plans a run: one model of its own, or those that answer
// questions.
func (c Config) PlanModels() []string {
	if c.Plan.Model == "" {
		return c.Triage.Models()
	}
	return []string{c.Plan.Model}
}

// inTurn returns the first model and then the others, each of them once.
func inTurn(first string, others ...string) []string {
	all := []string{first}
	for _, name := range others {
		if !slices.Contains(all, name) {
			all = append(all, name)
		}
	}
	return all
}

// SecondLooks reports whether a second agent doubts any answer. A missing access check
// always gets that second look.
func (c Config) SecondLooks() bool { return c.Triage.SecondLook || c.AccessChecks.Enabled }

// Mixes reports whether triage uses more than one model.
func (c Config) Mixes() bool {
	return len(c.Triage.Backup) > 0 || c.Triage.SecondLookModel != "" || c.Team.HelpersModel != ""
}

// Mixture says which models are in the mix, and what each of them does.
func (c Config) Mixture() string {
	parts := []string{c.Triage.Model + " answers"}
	for i, name := range c.Triage.Backup {
		when := "when a provider fails"
		if c.Triage.BackupWhenNotSure {
			when += " or an answer stays open"
		}
		parts = append(parts, fmt.Sprintf("%s takes over as number %d %s", name, i+2, when))
	}
	if c.Triage.SecondLookModel != "" {
		parts = append(parts, c.Triage.SecondLookModel+" does the second look")
	}
	if c.Team.HelpersModel != "" {
		parts = append(parts, c.Team.HelpersModel+" helps in a team")
	}
	return strings.Join(parts, ", ")
}

// Only returns the configuration with one model for everything that triage does.
func (c Config) Only(name string) Config {
	c.Triage.Model, c.Triage.Backup, c.Triage.BackupWhenNotSure = name, nil, false
	c.Triage.SecondLookModel, c.Team.HelpersModel = "", ""
	return c
}

// setting is a model with the name of the option that chose it.
type setting struct{ option, model string }

// triageModels returns every model that triage can use, with its option. The one of
// the helpers is not among them, because only a team has helpers.
func (c Config) triageModels() []setting {
	all := []setting{{"triage.model", c.Triage.Model}}
	all = append(all, backups("triage", c.Triage.Backup)...)
	if c.SecondLooks() && c.Triage.SecondLookModel != "" {
		all = append(all, setting{"triage.second_look_model", c.Triage.SecondLookModel})
	}
	return all
}

func (c Config) agentModels() []setting {
	return append([]setting{{"agent.model", c.Agent.Model}}, backups("agent", c.Agent.Backup)...)
}
