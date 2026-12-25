package config

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestParseReportsEveryProblemAtOnce(t *testing.T) {
	t.Parallel()
	_, err := Parse("mendwire.yml", []byte(`
version: 2
mode: merge
fail_on: urgent
sources: {osv: false, zero_wire: false, vendor: false}
watch: [{repository: sdk}]
ignore: [{path: docs/a.yml, repository: web}]
repositories: [{name: web, owner: "@sam"}, {name: web}]
limits: {pull_requests: 0, agent_runs: -1, parallel: 0, test_timeout: 0s}
providers: [{name: Acme, url: "ftp://acme.test", key: TOKEN, prices: [{input: -1}]}]
agent: {enabled: true, model: glm-5.4, attempts: 0, max_budget_usd: 0, timeout: 0s}
triage: {mode: always, model: "", max_budget_usd: 0, max_question_usd: 0, timeout: 0s}
team: {enabled: true, helpers: -1, depth: -1, parallel: 0}
tracker: {repository: security, new_issues: -1, deadlines: {high: -1}}
scanners: {gitleaks_history: true}
`))
	want := `mendwire.yml: version must be 1, not 2
mode must be "report" or "pull-request", not "merge"
fail_on must be low, medium, high or critical, not "urgent"
sources: at least one must be enabled
watch[0]: repository must look like owner/name, not "sdk"
watch[0]: ecosystem must be one of npm, PyPI, Go, crates.io, RubyGems, Packagist, not ""
watch[0]: packages is required
ignore[0]: id is required
ignore[0]: reason is required, so the decision can be reviewed later
ignore[0]: path only works for the rule of a scanner, such as zizmor/artipacked
ignore[0]: repository must look like owner/name, not "web"
repositories[0]: name must look like owner/name, not "web"
repositories[0]: owner must be a GitHub user name without @, not "@sam"
repositories[1]: name must look like owner/name, not "web"
repositories[1]: web is listed twice
limits.pull_requests must be at least 1
limits.agent_runs cannot be negative
limits.parallel must be at least 1
limits.test_timeout must be positive
providers[0]: name may only have small letters, digits and hyphens, not "Acme"
providers[0]: url must start with https://, or with http:// for this computer, and have no password or query
providers[0]: key is the name of an environment variable that ends in _KEY, not the key itself
providers[0].prices[0]: model is required
providers[0].prices[0]: a price cannot be negative
agent.model: "glm-5.4" does not say who runs it; write provider/model, for example llmgateway/glm-5.4
agent.attempts must be at least 1
agent.max_budget_usd must be positive
agent.timeout must be positive
triage.mode must be "off", "watch", "suggest" or "lead", not "always"
triage.model: is required
triage.max_budget_usd must be positive
triage.max_question_usd must be positive
triage.timeout must be positive
team.helpers cannot be negative
team.depth cannot be negative
team.parallel must be at least 1
tracker.repository must look like owner/name, not "security"
tracker.new_issues cannot be negative
tracker.deadlines cannot be negative
scanners.gitleaks_history needs scanners.gitleaks, to know which secrets are in the current files`
	if got := fmt.Sprint(err); got != want {
		t.Errorf("problems:\n%s\n\nwant:\n%s", got, want)
	}
}

// A limit that is not a number would hold nothing back.
func TestTheLimitForAMonthIsAnAmount(t *testing.T) {
	t.Parallel()
	const tracker = "tracker: {repository: acme/security}\n"
	const wrong = "mendwire.yml: limits.monthly_usd must be more than 0; leave it out to have no limit, and turn agent and triage off to spend nothing"
	for text, want := range map[string]string{
		tracker:                                 "<nil>",
		tracker + "limits: {monthly_usd: 50}":   "<nil>",
		tracker + "limits: {monthly_usd: 0.5}":  "<nil>",
		tracker + "limits: {monthly_usd: 0}":    wrong,
		tracker + "limits: {monthly_usd: -1}":   wrong,
		tracker + "limits: {monthly_usd: .nan}": wrong,
		tracker + "limits: {monthly_usd: .inf}": wrong,
		"limits: {monthly_usd: 50}":             "mendwire.yml: limits.monthly_usd needs tracker.repository, because an issue there counts what was spent",
	} {
		_, err := Parse("mendwire.yml", []byte("version: 1\n"+text+"\n"))
		if got := fmt.Sprint(err); got != want {
			t.Errorf("%s:\n%s\nwant:\n%s", text, got, want)
		}
	}
}

func TestATeamNeedsAModelWithItsProvider(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]string{
		"triage: {mode: watch}":                            "mendwire.yml: triage.model: claude-sonnet-5-6 runs in Claude Code, which works alone; a team needs a model with its provider, for example llmgateway/claude-sonnet-5-6",
		"agent: {enabled: true}":                           "mendwire.yml: agent.model: claude-sonnet-5-6 runs in Claude Code, which works alone; a team needs a model with its provider, for example llmgateway/claude-sonnet-5-6",
		"triage: {mode: watch, model: llmgateway/glm-5.4}": "<nil>",
		"mode: report":                                     "<nil>", // no agent works at all
	} {
		_, err := Parse("mendwire.yml", []byte("version: 1\nteam: {enabled: true}\n"+text+"\n"))
		if got := fmt.Sprint(err); got != want {
			t.Errorf("%s:\n%s\nwant:\n%s", text, got, want)
		}
	}
}

func TestAPlanNeedsMoneyToShare(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]string{
		"plan: {enabled: true}":                                           "mendwire.yml: plan.enabled needs triage.mode to be on: without questions, there is no money to share",
		"triage: {mode: watch}\nplan: {enabled: true}":                    "<nil>",
		"triage: {mode: watch}\nplan: {enabled: true, model: glm-5.4}":    `mendwire.yml: plan.model: "glm-5.4" does not say who runs it; write provider/model, for example llmgateway/glm-5.4`,
		"triage: {mode: watch}\nplan: {enabled: true, max_budget_usd: 0}": "mendwire.yml: plan.max_budget_usd must be positive",
		"triage: {mode: watch}\nplan: {enabled: true, max_budget_usd: 3}": "mendwire.yml: plan.max_budget_usd is a part of triage.max_budget_usd, so it cannot be more than that",
		"triage: {mode: watch}\nplan: {enabled: true, timeout: 0s}":       "mendwire.yml: plan.timeout must be positive",
		"ask_first: {jobs: [repair, plan], above_usd: 0.5, wait: 1h}":     "<nil>",
		"ask_first: {jobs: [repairs]}":                                    `mendwire.yml: ask_first.jobs must be from question, code, access, repair, workaround, repair-code, review, plan, not "repairs"`,
		"ask_first: {above_usd: -1}":                                      "mendwire.yml: ask_first.above_usd must not be negative",
		"ask_first: {above_usd: .nan}":                                    "mendwire.yml: ask_first.above_usd must not be negative",
		"ask_first: {wait: 0s}":                                           "mendwire.yml: ask_first.wait must be positive",
		"plan: {max_budget_usd: 0, timeout: 0s}":                          "<nil>", // it is off
		"team: {enabled: true}\ntriage: {mode: watch, model: llmgateway/glm-5.4}\nplan: {enabled: true, model: claude-sonnet-5-6}": "<nil>", // the lead always works alone
	} {
		_, err := Parse("mendwire.yml", []byte("version: 1\n"+text+"\n"))
		if got := fmt.Sprint(err); got != want {
			t.Errorf("%s:\n%s\nwant:\n%s", text, got, want)
		}
	}
}

func TestEvalSettingsAreChecked(t *testing.T) {
	t.Parallel()
	const base = "version: 1\nrepositories: [{name: a/web, answers: answers/web.yml}]\n"
	for name, test := range map[string]struct{ eval, want string }{
		"a weekly budget of zero": {"eval: {max_budget_usd: {weekly: 0, monthly: 5, change: 1}}", "eval.max_budget_usd.weekly must be an amount above 0"},
		"a negative monthly one":  {"eval: {max_budget_usd: {weekly: 1, monthly: -5, change: 1}}", "eval.max_budget_usd.monthly must be an amount above 0"},
		"a budget without an end": {"eval: {max_budget_usd: {change: .inf}}", "eval.max_budget_usd.change must be an amount above 0"},
		"a budget of nothing":     {"eval: {max_budget_usd: {weekly: .nan}}", "eval.max_budget_usd.weekly must be an amount above 0"},
		"an unknown arm":          {"eval: {max_budget_usd: {weekly: 1, monthly: 5, change: 1}, arms: [single, duo]}", `eval.arms[1]: "duo" is not an arm; use one of always-not-sure, no-code, single, single-no-notes, single-graph, single-guides, single-second-look, single-knowledge, single-false-region, single-corrections, team, team-graph, team-memory, team-poison`},
		"an arm listed twice":     {"eval: {max_budget_usd: {weekly: 1, monthly: 5, change: 1}, arms: [single, single]}", "eval.arms[1]: single is listed twice"},
		"a model without its provider": {
			"team: {enabled: true}\neval: {max_budget_usd: {weekly: 1, monthly: 5, change: 1}, models: [glm-5.4]}",
			`eval.models[0]: "glm-5.4" does not say who runs it; write provider/model, for example llmgateway/glm-5.4`,
		},
		"an Anthropic model for a team": {
			"team: {enabled: true}\neval: {max_budget_usd: {weekly: 1, monthly: 5, change: 1}, models: [claude-sonnet-5-6]}",
			"eval.models[0]: claude-sonnet-5-6 runs in Claude Code, which works alone; a team needs a model with its provider, for example llmgateway/claude-sonnet-5-6",
		},
		"an Anthropic model for the map": {
			"eval: {max_budget_usd: {weekly: 1, monthly: 5, change: 1}, models: [claude-sonnet-5-6], arms: [single, single-graph]}",
			"eval.models[0]: claude-sonnet-5-6 runs in Claude Code, which reads the files in its own way; the arm single-graph needs a model with its provider, for example llmgateway/claude-sonnet-5-6",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := Parse("mendwire.yml", []byte(base+test.eval+"\n"))
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Errorf("err = %v\nwant a problem with %q", err, test.want)
			}
		})
	}
}

func TestAnEvalWithoutABudgetMaySpendTwentyDollars(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]EvalBudgets{
		"eval: {arms: [single]}":                                {Weekly: 20, Monthly: 20, Change: 20},
		"eval: {arms: [single], max_budget_usd: {monthly: 60}}": {Weekly: 20, Monthly: 60, Change: 20},
	} {
		cfg, err := Parse("mendwire.yml", []byte("version: 1\nrepositories: [{name: a/web, answers: answers/web.yml}]\n"+text+"\n"))
		if err != nil || cfg.Eval.MaxBudgetUSD != want {
			t.Errorf("%s: %+v, %v; want %+v", text, cfg.Eval.MaxBudgetUSD, err, want)
		}
	}
}

func TestTheTriageModelIsCheckedWhenTheEvalNamesNoModels(t *testing.T) {
	t.Parallel()
	const text = "version: 1\nrepositories: [{name: a/web, answers: answers/web.yml}]\n"
	const budgets = "eval: {max_budget_usd: {weekly: 1, monthly: 5, change: 1}%s}\n"
	_, err := Parse("mendwire.yml", []byte(text+fmt.Sprintf(budgets, "")))
	want := "eval.models: claude-sonnet-5-6 runs in Claude Code, which works alone; a team needs a model with its provider, for example llmgateway/claude-sonnet-5-6"
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("err = %v\nwant a problem with %q", err, want)
	}
	_, err = Parse("mendwire.yml", []byte(text+fmt.Sprintf(budgets, ", arms: [always-not-sure, no-code]")))
	want = "eval.models: claude-sonnet-5-6 runs in Claude Code, which can always read the files; the arm no-code needs a model with its provider, for example llmgateway/claude-sonnet-5-6"
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("err = %v\nwant a problem with %q", err, want)
	}
	for _, extra := range []string{", arms: [single]", ", arms: [always-not-sure]", ", models: [llmgateway/m], arms: [no-code]", ", models: [claude-sonnet-5-6], arms: [single]"} {
		if _, err := Parse("mendwire.yml", []byte(text+fmt.Sprintf(budgets, extra))); err != nil {
			t.Errorf("%s: %v", extra, err)
		}
	}
}

func TestAnEmptyEvalSectionIsValidWithoutAnswers(t *testing.T) {
	t.Parallel()
	for _, text := range []string{"version: 1\n", "version: 1\neval: {}\nrepositories: [{name: a/web}]\n"} {
		if _, err := Parse("mendwire.yml", []byte(text)); err != nil {
			t.Errorf("%q: %v", text, err)
		}
	}
}

func TestEvalModelsFallBackToTheTriageModel(t *testing.T) {
	t.Parallel()
	cfg := Default()
	if got := cfg.EvalModels(); !slices.Equal(got, []string{"claude-sonnet-5-6"}) {
		t.Errorf("EvalModels() = %v", got)
	}
	cfg.Eval.Models = []string{"llmgateway/glm-5.4"}
	if got := cfg.EvalModels(); !slices.Equal(got, []string{"llmgateway/glm-5.4"}) {
		t.Errorf("EvalModels() = %v", got)
	}
}

// The two arms about the organization and the regions need more than most answer
// files have, so they start only when somebody names them.
func TestAnEvalWithoutAListOfArmsLeavesOutTheTwoWithTexts(t *testing.T) {
	t.Parallel()
	want := slices.DeleteFunc(slices.Clone(EvalArms), func(arm string) bool {
		return arm == "single-guides" || arm == "single-second-look" || arm == "single-knowledge" || arm == "single-false-region" || arm == "single-corrections"
	})
	if !slices.Equal(DefaultEvalArms, want) || !slices.Contains(want, "single-graph") {
		t.Errorf("the arms without a list are %v, want %v", DefaultEvalArms, want)
	}
	named := "version: 1\nrepositories: [{name: a/web, answers: answers/web.yml}]\n" +
		"eval: {max_budget_usd: {weekly: 1, monthly: 5, change: 1}, models: [claude-sonnet-5-6], arms: [single, single-knowledge, single-false-region]}\n"
	if _, err := Parse("mendwire.yml", []byte(named)); err != nil {
		t.Errorf("the new arms need no team: %v", err)
	}
}

func TestAccessChecksNeedAPrivatePlaceAndAModel(t *testing.T) {
	t.Parallel()
	const on = "access_checks: {enabled: true}\n"
	for text, want := range map[string]string{
		on:                             "mendwire.yml: access_checks.enabled needs triage.mode watch, suggest or lead, because the agents use its model, and it says where their answers appear",
		on + "triage: {mode: suggest}": "<nil>",
		"access_checks: {enabled: true, max_budget_usd: 0}\ntriage: {mode: watch}":                     "mendwire.yml: access_checks.max_budget_usd must be positive",
		on + "triage: {mode: watch}\ntracker: {repository: acme/security, allow_public: true}":         "mendwire.yml: access_checks.enabled does not work with tracker.allow_public, because an issue about a missing check shows strangers how to get in",
		"access_checks: {max_budget_usd: 1}\ntracker: {repository: acme/security, allow_public: true}": "<nil>",
	} {
		_, err := Parse("mendwire.yml", []byte("version: 1\n"+text+"\n"))
		if got := fmt.Sprint(err); got != want {
			t.Errorf("%s:\n%s\nwant:\n%s", text, got, want)
		}
	}
	if Default().AccessChecks.Enabled {
		t.Error("they are on, although nobody asked for them")
	}
}
