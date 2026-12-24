package config

import (
	"fmt"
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
triage: {mode: always, model: "", max_budget_usd: 0, timeout: 0s}
team: {enabled: true, helpers: 0, depth: 0, parallel: 0}
tracker: {repository: security, new_issues: -1, deadlines: {high: -1}}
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
triage.timeout must be positive
team.helpers must be at least 1
team.depth must be at least 1
team.parallel must be at least 1
tracker.repository must look like owner/name, not "security"
tracker.new_issues cannot be negative
tracker.deadlines cannot be negative`
	if got := fmt.Sprint(err); got != want {
		t.Errorf("problems:\n%s\n\nwant:\n%s", got, want)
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
