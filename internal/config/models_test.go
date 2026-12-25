package config

import (
	"fmt"
	"slices"
	"testing"
)

func TestTheModelsOfAJobAreAskedInTurn(t *testing.T) {
	t.Parallel()
	cfg := Default()
	cfg.Triage.Model, cfg.Triage.Backup = "a/small", []string{"b/large", "a/small", "c/last"}
	cfg.Agent.Model = "a/large"
	for name, test := range map[string]struct{ got, want []string }{
		"questions":              {cfg.Triage.Models(), []string{"a/small", "b/large", "c/last"}},
		"doubts without a model": {cfg.Triage.SecondModels(), []string{"a/small", "b/large", "c/last"}},
		"doubts":                 {Triage{Model: "a/small", Backup: []string{"b/large"}, SecondLookModel: "b/large"}.SecondModels(), []string{"b/large", "a/small"}},
		"changes":                {cfg.Agent.Models(), []string{"a/large"}},
	} {
		if !slices.Equal(test.got, test.want) {
			t.Errorf("%s: %v, want %v", name, test.got, test.want)
		}
	}
}

func TestOneModelAloneIsNoMix(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(*Config){
		"backup":      func(c *Config) { c.Triage.Backup = []string{"a/b"} },
		"second look": func(c *Config) { c.Triage.SecondLookModel = "a/b" },
		"helpers":     func(c *Config) { c.Team.HelpersModel = "a/b" },
	} {
		cfg := Default()
		if cfg.Mixes() {
			t.Fatal("the default configuration mixes models")
		}
		change(&cfg)
		if !cfg.Mixes() || !slices.Equal(cfg.EvalModels(), []string{Mix}) {
			t.Errorf("%s: mixes: %t, the eval measures %v", name, cfg.Mixes(), cfg.EvalModels())
		}
		if alone := cfg.Only("a/c"); alone.Mixes() || alone.Triage.BackupWhenNotSure || !slices.Equal(alone.EvalModels(), []string{"a/c"}) {
			t.Errorf("%s: with only one model, triage is %+v", name, alone.Triage)
		}
	}
}

func TestEveryNamedModelIsChecked(t *testing.T) {
	t.Parallel()
	const alone = " runs in Claude Code, which works alone; a team needs a model with its provider, for example llmgateway/claude-sonnet-5-6"
	const nobody = `"glm-5.4" does not say who runs it; write provider/model, for example llmgateway/glm-5.4`
	const eval = "repositories: [{name: a/web, answers: answers/web.yml}]\neval: {max_budget_usd: {weekly: 1, monthly: 5, change: 1}, arms: [single], models: [mix]}\n"
	for text, want := range map[string]string{
		"triage: {backup: [llmgateway/glm-5.4], backup_when_not_sure: true}":                              "<nil>",
		"triage: {backup: [glm-5.4]}":                                                                     "triage.backup[0]: " + nobody,
		"triage: {backup: [claude-sonnet-5-6]}":                                                           "triage.backup[0]: claude-sonnet-5-6 is already in triage.model",
		"triage: {backup: [llmgateway/a, llmgateway/a]}":                                                  "triage.backup[1]: llmgateway/a is already in triage.backup[0]",
		"triage: {backup_when_not_sure: true}":                                                            "triage.backup_when_not_sure needs a model in triage.backup",
		"triage: {second_look: true, second_look_model: glm-5.4}":                                         "triage.second_look_model: " + nobody,
		"triage: {second_look: true, second_look_model: claude-sonnet-5-6}":                               "<nil>",
		"triage: {mode: watch, second_look_model: glm-5.4}\naccess_checks: {enabled: true}":               "triage.second_look_model: " + nobody,
		"agent: {enabled: true, backup: [glm-5.4]}":                                                       "agent.backup[0]: " + nobody,
		"agent: {backup: [glm-5.4]}":                                                                      "<nil>", // it is off
		"team: {enabled: true, helpers_model: glm-5.4}":                                                   "team.helpers_model: " + nobody,
		"team: {enabled: true, helpers_model: claude-sonnet-5-6}":                                         "team.helpers_model: claude-sonnet-5-6" + alone,
		"team: {enabled: true}\ntriage: {mode: watch, model: llmgateway/a, backup: [claude-sonnet-5-6]}":  "triage.backup[0]: claude-sonnet-5-6" + alone,
		"team: {enabled: true}\nagent: {enabled: true, model: llmgateway/a, backup: [claude-sonnet-5-6]}": "agent.backup[0]: claude-sonnet-5-6" + alone,
		eval: "eval.models[0]: mix stands for several models, but triage has only one; add triage.backup, triage.second_look_model or team.helpers_model",
		eval + "triage: {backup: [llmgateway/a]}": "<nil>",
		"repositories: [{name: a/web, answers: answers/web.yml}]\neval: {max_budget_usd: {weekly: 1, monthly: 5, change: 1}, arms: [team]}\ntriage: {model: llmgateway/a, second_look_model: claude-sonnet-5-6}": "eval.models with triage.second_look_model: claude-sonnet-5-6" + alone,
	} {
		_, err := Parse("mendwire.yml", []byte("version: 1\n"+text+"\n"))
		if want != "<nil>" {
			want = "mendwire.yml: " + want
		}
		if got := fmt.Sprint(err); got != want {
			t.Errorf("%s:\n%s\nwant:\n%s", text, got, want)
		}
	}
}
