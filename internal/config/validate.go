package config

import (
	"errors"
	"fmt"
	"io/fs"
	"math"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/steer"
)

// account is the name of a GitHub user or organization. That of a user whom a
// company manages ends in an underscore and a short code.
const account = `[A-Za-z0-9][A-Za-z0-9-]*(?:_[A-Za-z0-9]+)?`

var (
	repositoryPattern = regexp.MustCompile(`^` + account + `/[A-Za-z0-9._-]+$`)
	userPattern       = regexp.MustCompile(`^` + account + `$`)
)

// ValidRepository reports whether the text has the form owner/name.
func ValidRepository(name string) bool { return repositoryPattern.MatchString(name) }

// problems collects what is wrong with a configuration.
type problems []error

// check adds a problem unless ok is true.
func (p *problems) check(ok bool, format string, args ...any) {
	if !ok {
		*p = append(*p, fmt.Errorf(format, args...))
	}
}

// checkPath adds a problem for a pattern that is not written like the paths it
// is compared with. One with "./" or "/" at the start, or with the separators of
// Windows, would never match.
func (p *problems) checkPath(name, pattern string) {
	path := strings.TrimSuffix(pattern, "/")
	ok := fs.ValidPath(path) && path != "." && !strings.Contains(path, `\`)
	p.check(ok, "%s must look like docs/a.yml, without ./ at the start, not %q", name, pattern)
}

// blank reports whether a text has nothing but spaces.
func blank(text string) bool { return strings.TrimSpace(text) == "" }

// Validate reports every problem at once, so one edit can fix them all.
func (c Config) Validate() error {
	var found problems
	found.check(c.Version != 0, `version is required: add "version: 1"`)
	found.check(c.Version == 0 || c.Version == 1, "version must be 1, not %d", c.Version)
	found.check(c.Mode == ModeReport || c.Mode == ModePullRequest, "mode must be %q or %q, not %q", ModeReport, ModePullRequest, c.Mode)
	severity, err := model.ParseSeverity(c.FailOn)
	found.check(err == nil && severity != model.SeverityUnknown, "fail_on must be low, medium, high or critical, not %q", c.FailOn)
	found.check(c.Sources.OSV || c.Sources.ZeroWire || c.Sources.Vendor, "sources: at least one must be enabled")
	c.checkWatch(&found)
	c.checkExcludePaths(&found)
	c.checkIgnore(&found)
	c.checkRevoked(&found)
	c.checkRepositories(&found)
	c.checkRegions(&found)
	c.checkLimits(&found)
	c.checkProviders(&found)
	c.checkAgent(&found)
	c.checkTriage(&found)
	c.checkPlan(&found)
	c.checkAskFirst(&found)
	c.checkAccess(&found)
	c.checkTeam(&found)
	c.checkTracker(&found)
	found.check(c.Scanners.Zizmor || !c.Scanners.FixWorkflows, "scanners.fix_workflows needs zizmor: true, because zizmor finds what there is to fix")
	ready := c.Scanners.Opengrep && c.Agent.Enabled && c.Triage.Mode.Shows()
	found.check(ready || !c.Scanners.FixCode, "scanners.fix_code needs opengrep: true, which finds the mistakes, triage.mode suggest or lead, which says which ones are real, and agent.enabled, because the agent repairs them")
	found.check(c.Limits.AgentRuns >= 2 || !c.Scanners.FixCode, "scanners.fix_code needs limits.agent_runs of 2 or more, because each repair takes a run for the test and one for the change")
	c.checkEval(&found)
	found.check(!c.Scanners.GitleaksHistory || c.Scanners.Gitleaks, "scanners.gitleaks_history needs scanners.gitleaks, to know which secrets are in the current files")
	return errors.Join(found...)
}

func (c Config) checkWatch(p *problems) {
	for i, watch := range c.Watch {
		p.check(ValidRepository(watch.Repository), "watch[%d]: repository must look like owner/name, not %q", i, watch.Repository)
		p.check(slices.Contains(model.PackageEcosystems, watch.Ecosystem), "watch[%d]: ecosystem must be one of %s, not %q", i, strings.Join(model.PackageEcosystems, ", "), watch.Ecosystem)
		p.check(len(watch.Packages) > 0, "watch[%d]: packages is required", i)
		p.check(!slices.ContainsFunc(watch.Packages, blank), "watch[%d]: packages has an empty name", i)
	}
}

func (c Config) checkExcludePaths(p *problems) {
	for i, pattern := range c.ExcludePaths {
		p.checkPath(fmt.Sprintf("exclude_paths[%d]", i), pattern)
	}
}

func (c Config) checkIgnore(p *problems) {
	for i, ignore := range c.Ignore {
		p.check(!blank(ignore.ID), "ignore[%d]: id is required", i)
		p.check(!blank(ignore.Reason), "ignore[%d]: reason is required, so the decision can be reviewed later", i)
		rule := strings.Contains(ignore.ID, "/") // such as zizmor/artipacked
		p.check(ignore.Path == "" || rule, "ignore[%d]: path only works for the rule of a scanner, such as zizmor/artipacked", i)
		if ignore.Path != "" {
			p.checkPath(fmt.Sprintf("ignore[%d]: path", i), ignore.Path)
		}
		p.check(ignore.Package == "" || !rule, "ignore[%d]: package only works for a vulnerability; use path for the rule of a scanner", i)
		p.check(ignore.Repository == "" || ValidRepository(ignore.Repository), "ignore[%d]: repository must look like owner/name, not %q", i, ignore.Repository)
	}
}

var (
	commitPattern   = regexp.MustCompile(`^[0-9a-f]{40}$`)
	variablePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,99}$`)
)

// checkRevoked quotes nothing of an entry, because somebody could write the secret
// there.
func (c Config) checkRevoked(p *problems) {
	p.check(len(c.Revoked) == 0 || c.Scanners.Gitleaks, "revoked needs scanners.gitleaks, which finds the secrets")
	seen := map[Revoked]bool{}
	for i, revoked := range c.Revoked {
		_, known := c.Repository(revoked.Repository)
		p.check(known, "revoked[%d]: repository must be one of repositories", i)
		isFile := fs.ValidPath(revoked.Path) && revoked.Path != "." && !strings.ContainsFunc(revoked.Path, unicode.IsControl)
		p.check(isFile, "revoked[%d]: path must be a file such as src/pay.js, without ./ at the start", i)
		p.check(revoked.Line > 0, "revoked[%d]: line is required", i)
		p.check(commitPattern.MatchString(revoked.Commit), "revoked[%d]: commit must be the whole hash that the issue names", i)
		p.check(variablePattern.MatchString(revoked.Variable), "revoked[%d]: variable must be a name such as STRIPE_KEY, with letters, digits and _", i)
		place := revoked
		place.Repository, place.Variable = strings.ToLower(revoked.Repository), ""
		p.check(!seen[place], "revoked[%d]: this place is listed twice", i)
		seen[place] = true
	}
}

func (c Config) checkRepositories(p *problems) {
	seen := map[string]bool{}
	for i, repository := range c.Repositories {
		name := strings.ToLower(repository.Name) // for GitHub, Acme/Web is acme/web
		p.check(ValidRepository(repository.Name), "repositories[%d]: name must look like owner/name, not %q", i, repository.Name)
		p.check(!seen[name], "repositories[%d]: %s is listed twice", i, repository.Name)
		seen[name] = true
		p.check(repository.Owner == "" || userPattern.MatchString(repository.Owner), "repositories[%d]: owner must be a GitHub user name without @, not %q", i, repository.Owner)
		for j, command := range repository.Test {
			p.check(!runsNothing(command), "repositories[%d].test[%d] runs nothing, so it would always pass", i, j)
		}
		for j, pattern := range repository.ExcludePaths {
			p.checkPath(fmt.Sprintf("repositories[%d].exclude_paths[%d]", i, j), pattern)
		}
	}
}

// runsNothing reports whether a shell command is blank or only has comments.
// The shell calls that a success.
func runsNothing(command string) bool {
	for line := range strings.Lines(command) {
		if line = strings.TrimSpace(line); line != "" && line[0] != '#' {
			return false
		}
	}
	return true
}

func (c Config) checkLimits(p *problems) {
	p.check(c.Limits.PullRequests > 0, "limits.pull_requests must be at least 1")
	p.check(c.Limits.AgentRuns >= 0, "limits.agent_runs cannot be negative")
	p.check(c.Limits.Parallel > 0, "limits.parallel must be at least 1")
	p.check(c.Limits.TestTimeout > 0, "limits.test_timeout must be positive")
	if limit := c.Limits.MonthlyUSD; limit != nil {
		p.check(*limit > 0 && !math.IsInf(*limit, 0), "limits.monthly_usd must be more than 0; leave it out to have no limit, and turn agent and triage off to spend nothing") // not a number is not more than 0
		p.check(c.Tracker.Repository != "", "limits.monthly_usd needs tracker.repository, because an issue there counts what was spent")
	}
}

// maxReviewRounds keeps the text of a pull request short, which lists every wish that
// got an answer.
const maxReviewRounds = 20

func (c Config) checkAgent(p *problems) {
	if !c.Agent.Enabled {
		return
	}
	p.checkModels(c, c.agentModels())
	p.check(c.Agent.Attempts > 0, "agent.attempts must be at least 1")
	p.check(c.Agent.MaxBudgetUSD > 0, "agent.max_budget_usd must be positive")
	p.check(c.Agent.Timeout > 0, "agent.timeout must be positive")
	p.check(c.Agent.ReviewRounds >= 0 && c.Agent.ReviewRounds <= maxReviewRounds, "agent.review_rounds must be between 0 and %d", maxReviewRounds)
}

func (c Config) checkTriage(p *problems) {
	p.check(slices.Contains([]TriageMode{TriageOff, TriageWatch, TriageSuggest, TriageLead}, c.Triage.Mode),
		"triage.mode must be %q, %q, %q or %q, not %q", TriageOff, TriageWatch, TriageSuggest, TriageLead, c.Triage.Mode)
	p.checkModels(c, c.triageModels()) // the label on an issue uses them in every mode
	p.check(!c.Triage.BackupWhenNotSure || len(c.Triage.Backup) > 0, "triage.backup_when_not_sure needs a model in triage.backup")
	if !c.Triage.Mode.Asks() {
		return
	}
	p.check(c.Triage.MaxBudgetUSD > 0, "triage.max_budget_usd must be positive")
	p.check(c.Triage.MaxQuestionUSD > 0, "triage.max_question_usd must be positive")
	p.check(c.Triage.Timeout > 0, "triage.timeout must be positive")
}

func (c Config) checkPlan(p *problems) {
	if !c.Plan.Enabled {
		return
	}
	p.check(c.Triage.Mode.Asks(), "plan.enabled needs triage.mode to be on: without questions, there is no money to share")
	if c.Plan.Model != "" {
		p.checkModels(c, []setting{{"plan.model", c.Plan.Model}})
	}
	p.check(c.Plan.MaxBudgetUSD > 0, "plan.max_budget_usd must be positive")
	p.check(!(c.Plan.MaxBudgetUSD > c.Triage.MaxBudgetUSD), "plan.max_budget_usd is a part of triage.max_budget_usd, so it cannot be more than that")
	p.check(c.Plan.Timeout > 0, "plan.timeout must be positive")
}

func (c Config) checkAskFirst(p *problems) {
	for _, job := range c.AskFirst.Jobs {
		p.check(slices.Contains(steer.Kinds, job), "ask_first.jobs must be from %s, not %q", steer.List(steer.Kinds), job)
	}
	p.check(c.AskFirst.AboveUSD >= 0, "ask_first.above_usd must not be negative") // YAML knows .nan, which is not even that
	p.check(c.AskFirst.Wait > 0, "ask_first.wait must be positive")
}

func (c Config) checkAccess(p *problems) {
	if !c.AccessChecks.Enabled {
		return
	}
	p.check(c.Triage.Mode.Asks(), "access_checks.enabled needs triage.mode watch, suggest or lead, because the agents use its model, and it says where their answers appear")
	p.check(c.AccessChecks.MaxBudgetUSD > 0, "access_checks.max_budget_usd must be positive")
	p.check(!c.Tracker.AllowPublic, "access_checks.enabled does not work with tracker.allow_public, because an issue about a missing check shows strangers how to get in")
}

// backups names the models of a list that takes over.
func backups(job string, names []string) []setting {
	var all []setting
	for i, name := range names {
		all = append(all, setting{fmt.Sprintf("%s.backup[%d]", job, i), name})
	}
	return all
}

// checkModels adds a problem for each model that nobody can find, and for one that
// would take over for itself.
func (p *problems) checkModels(c Config, all []setting) {
	taken := map[string]string{}
	for _, one := range all {
		_, err := c.FindModel(one.model)
		p.check(err == nil, "%s: %v", one.option, err)
		if strings.Contains(one.option, ".backup[") {
			p.check(taken[one.model] == "", "%s: %s is already in %s", one.option, one.model, taken[one.model])
		}
		taken[one.model] = one.option
	}
}

func (c Config) checkTeam(p *problems) {
	if !c.Team.Enabled {
		return
	}
	p.check(c.Team.Helpers >= 0, "team.helpers cannot be negative")
	p.check(c.Team.Depth >= 0, "team.depth cannot be negative")
	p.check(c.Team.Parallel > 0, "team.parallel must be at least 1")
	if c.Triage.Mode.Asks() {
		p.checkMembers(c, c.triageModels())
	}
	if c.Agent.Enabled {
		p.checkMembers(c, c.agentModels())
	}
	if c.Team.HelpersModel != "" {
		helpers := []setting{{"team.helpers_model", c.Team.HelpersModel}}
		p.checkModels(c, helpers)
		p.checkMembers(c, helpers)
	}
}

// checkMembers adds a problem for each model that cannot be in a team.
func (p *problems) checkMembers(c Config, all []setting) {
	for _, one := range all {
		if model, err := c.FindModel(one.model); err == nil {
			p.check(model.Provider.Name != Anthropic, "%s: %v", one.option, WorksAlone(one.model))
		}
	}
}

func (c Config) checkTracker(p *problems) {
	p.check(c.Tracker.Repository == "" || ValidRepository(c.Tracker.Repository), "tracker.repository must look like owner/name, not %q", c.Tracker.Repository)
	p.check(c.Tracker.NewIssues >= 0, "tracker.new_issues cannot be negative")
	p.check(min(c.Tracker.Deadlines.Exploited, c.Tracker.Deadlines.Critical, c.Tracker.Deadlines.High) >= 0, "tracker.deadlines cannot be negative")
}

// checkEval checks the eval, which only runs for repositories with answers.
func (c Config) checkEval(p *problems) {
	if !slices.ContainsFunc(c.Repositories, func(r Repository) bool { return r.Answers != "" }) {
		return
	}
	budgets := c.Eval.MaxBudgetUSD
	amount := func(limit float64) bool { return limit > 0 && !math.IsInf(limit, 0) } // YAML knows .inf, which limits nothing
	p.check(amount(budgets.Weekly), "eval.max_budget_usd.weekly must be an amount above 0")
	p.check(amount(budgets.Monthly), "eval.max_budget_usd.monthly must be an amount above 0")
	p.check(amount(budgets.Change), "eval.max_budget_usd.change must be an amount above 0")
	seen := map[string]bool{}
	for i, arm := range c.Eval.Arms {
		p.check(slices.Contains(EvalArms, arm), "eval.arms[%d]: %q is not an arm; use one of %s", i, arm, strings.Join(EvalArms, ", "))
		p.check(!seen[arm], "eval.arms[%d]: %s is listed twice", i, arm)
		seen[arm] = true
	}
	p.check(!c.Eval.Plan || len(c.Eval.Arms) == 0 || seen["single"], "eval.plan needs the arm single, because it uses the answers of that arm")
	teams := len(c.Eval.Arms) == 0 || slices.ContainsFunc(c.Eval.Arms, func(arm string) bool { return strings.HasPrefix(arm, "team") })
	// Without a list of arms, teams is true.
	blind, graph := slices.Contains(c.Eval.Arms, "no-code"), slices.Contains(c.Eval.Arms, "single-graph")
	for _, one := range c.evalModels(p) {
		found, err := c.FindModel(one.model)
		p.check(err == nil, "%s: %v", one.option, err)
		name := one.model
		switch {
		case err != nil:
		case teams:
			p.check(found.Provider.Name != Anthropic, "%s: %v", one.option, WorksAlone(name))
		case blind:
			p.check(found.Provider.Name != Anthropic, "%s: %s runs in Claude Code, which can always read the files; the arm no-code needs a model with its provider, for example llmgateway/%s", one.option, name, name)
		case graph:
			p.check(found.Provider.Name != Anthropic, "%s: %s runs in Claude Code, which reads the files in its own way; the arm single-graph needs a model with its provider, for example llmgateway/%s", one.option, name, name)
		}
	}
}

// evalModels returns the models of the eval with their options. A mix is all models
// that are in it.
func (c Config) evalModels(p *problems) []setting {
	var all []setting
	for i, name := range c.EvalModels() {
		option := fmt.Sprintf("eval.models[%d]", i)
		if len(c.Eval.Models) == 0 {
			option = "eval.models" // empty, so it is what triage uses
		}
		if name != Mix {
			all = append(all, setting{option, name})
			continue
		}
		p.check(c.Mixes(), "%s: %s stands for several models, but triage has only one; add triage.backup, triage.second_look_model or team.helpers_model", option, Mix)
		c.Triage.SecondLook = true // an arm of the eval can turn it on
		for _, one := range c.triageModels() {
			all = append(all, setting{option + " with " + one.option, one.model})
		}
		if c.Team.HelpersModel != "" {
			all = append(all, setting{option + " with team.helpers_model", c.Team.HelpersModel})
		}
	}
	return all
}
