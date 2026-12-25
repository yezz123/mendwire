// Package config loads and validates mendwire.yml.
//
// The same file format serves two purposes. In an application repository it
// tunes `mendwire check`. In the central repository it also lists the
// repositories that `mendwire run` looks after.
package config

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/glob"
	"github.com/yezz123/mendwire/internal/inventory"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/steer"
)

// Mode says how far Mendwire may go on its own.
type Mode string

// Modes. ModeReport is the default and never writes to a repository.
const (
	ModeReport      Mode = "report"
	ModePullRequest Mode = "pull-request"
)

// Config is the whole file.
type Config struct {
	Version int  `yaml:"version"`
	Mode    Mode `yaml:"mode"`

	// FailOn is the lowest severity that fails a check.
	FailOn string `yaml:"fail_on"`
	// IgnoreUnfixed leaves findings without a published fix out of the verdict.
	IgnoreUnfixed bool `yaml:"ignore_unfixed"`

	Sources Sources `yaml:"sources"`
	// Watch adds repositories whose own advisories are read directly.
	Watch []Watch `yaml:"watch"`
	// PrivatePackages are never sent to an outside service.
	PrivatePackages []string `yaml:"private_packages"`
	ExcludePaths    []string `yaml:"exclude_paths"`
	// ProductionGroups names groups of development packages that run in
	// production all the same.
	ProductionGroups []string `yaml:"production_groups"`
	Ignore           []Ignore `yaml:"ignore"`
	// Revoked names leaked secrets that no longer work.
	Revoked []Revoked `yaml:"revoked"`

	// Organization and Regions hold what people know, for the agent.
	Organization Organization `yaml:"organization"`
	Regions      []Region     `yaml:"regions"`

	Repositories []Repository `yaml:"repositories"`
	Limits       Limits       `yaml:"limits"`
	// Providers run models that are not from Anthropic.
	Providers []Provider `yaml:"providers"`
	Agent     Agent      `yaml:"agent"`
	Triage    Triage     `yaml:"triage"`
	Plan      Plan       `yaml:"plan"`
	AskFirst  AskFirst   `yaml:"ask_first"`
	// AccessChecks looks for mistakes that no rule describes.
	AccessChecks AccessChecks `yaml:"access_checks"`
	// Graph lets an agent that works alone ask a map of the code, if Graphify is
	// installed. A team has a setting of its own.
	Graph bool `yaml:"graph"`
	// Guides lets the agents read short guides about kinds of vulnerabilities.
	Guides   bool     `yaml:"guides"`
	Team     Team     `yaml:"team"`
	Tracker  Tracker  `yaml:"tracker"`
	Scanners Scanners `yaml:"scanners"`
	Eval     Eval     `yaml:"eval"`
}

// Scanners turns on other tools for `mendwire run`. They need Docker.
type Scanners struct {
	Trivy       bool `yaml:"trivy"`        // more about known vulnerabilities
	TrivyConfig bool `yaml:"trivy_config"` // unsafe settings of servers and clouds
	Gitleaks    bool `yaml:"gitleaks"`     // secrets in the files
	// GitleaksHistory also looks for secrets in the older commits. It needs Gitleaks,
	// to know which of them are in the current files too.
	GitleaksHistory bool `yaml:"gitleaks_history"`
	Zizmor          bool `yaml:"zizmor"`   // unsafe GitHub Actions workflows
	Opengrep        bool `yaml:"opengrep"` // mistakes in the project's own code
	// FixWorkflows lets Mendwire propose repairs of what zizmor finds. Without it,
	// no change of Mendwire can touch a workflow.
	FixWorkflows bool `yaml:"fix_workflows"`
	// FixCode lets the agent propose repairs of the mistakes that Opengrep finds and
	// that triage calls real.
	FixCode bool `yaml:"fix_code"`
}

// RepairsWorkflows reports whether pull requests may change workflows.
func (c Config) RepairsWorkflows() bool {
	return c.Mode == ModePullRequest && c.Scanners.Zizmor && c.Scanners.FixWorkflows
}

// RepairsCode reports whether an agent may repair mistakes in the projects' own code.
func (c Config) RepairsCode() bool {
	return c.Mode == ModePullRequest && c.Scanners.Opengrep && c.Scanners.FixCode && c.Agent.Enabled && c.Triage.Mode.Shows()
}

// Revoked is a person's word that a leaked secret no longer works. Mendwire may
// then propose to read a new one from the environment.
type Revoked struct {
	Repository string `yaml:"repository"`
	Path       string `yaml:"path"`
	Line       int    `yaml:"line"`
	// Commit has the secret in this line. A new secret in the same place is another
	// one, which nobody has revoked.
	Commit string `yaml:"commit"`
	// Variable gets the new secret.
	Variable string `yaml:"variable"`
}

// RevokedIn returns the revoked secrets of a repository, if pull requests may be
// about them.
func (c Config) RevokedIn(repository string) []Revoked {
	if c.Mode != ModePullRequest || !c.Scanners.Gitleaks {
		return nil
	}
	return slices.DeleteFunc(slices.Clone(c.Revoked), func(r Revoked) bool { return !strings.EqualFold(r.Repository, repository) })
}

// Sources switches advisory feeds on and off.
type Sources struct {
	OSV      bool `yaml:"osv"`
	ZeroWire bool `yaml:"zero_wire"`
	Vendor   bool `yaml:"vendor"`
	// KEV and EPSS add what is known about attacks to the findings.
	KEV  bool `yaml:"kev"`
	EPSS bool `yaml:"epss"`
}

// Watch names a repository that publishes advisories for some packages.
type Watch struct {
	Repository string   `yaml:"repository"`
	Ecosystem  string   `yaml:"ecosystem"`
	Packages   []string `yaml:"packages"`
}

// Ignore accepts a known risk, optionally for one package and until a date.
type Ignore struct {
	ID      string `yaml:"id"`
	Package string `yaml:"package"`
	// Path limits an entry for a scanner's rule, such as zizmor/artipacked, to
	// some files.
	Path string `yaml:"path"`
	// Repository limits the entry to one of the configured repositories.
	Repository string `yaml:"repository"`
	Reason     string `yaml:"reason"`
	Until      Date   `yaml:"until"`
}

// Matches reports whether the entry covers a finding on the given day. The
// entry still applies on its last day.
func (i Ignore) Matches(finding model.Finding, now time.Time) bool {
	if i.expired(now) {
		return false
	}
	if i.Package != "" && !finding.Component.Named(i.Package) {
		return false
	}
	return slices.Contains(finding.Advisory.IDs(), i.ID)
}

func (i Ignore) expired(now time.Time) bool {
	return !i.Until.IsZero() && !now.Before(i.Until.AddDate(0, 0, 1))
}

// Covers reports whether the entry accepts a weakness on the given day.
func (i Ignore) Covers(weakness model.Weakness, now time.Time) bool {
	return !i.expired(now) && i.ID == weakness.ID() && (i.Path == "" || glob.Match(i.Path, weakness.File))
}

// Reading returns how to read the files of a repository. Its own settings add to
// those for all repositories.
func (c Config) Reading(repository Repository) inventory.Options {
	return inventory.Options{
		Exclude:    slices.Concat(c.ExcludePaths, repository.ExcludePaths),
		Production: slices.Concat(c.ProductionGroups, repository.ProductionGroups),
	}
}

// IgnoredIn returns the entries that apply to a repository. Without a name, it
// returns those that apply everywhere.
func (c Config) IgnoredIn(repository string) []Ignore {
	var entries []Ignore
	for _, entry := range c.Ignore {
		if entry.Repository == "" || strings.EqualFold(entry.Repository, repository) {
			entries = append(entries, entry)
		}
	}
	return entries
}

// Repository is one project that `mendwire run` looks after.
type Repository struct {
	Name   string `yaml:"name"`
	Branch string `yaml:"branch"`
	// Owner is the GitHub user who looks after new issues about the project.
	Owner string `yaml:"owner"`
	// Notes is a text file with facts about the project for the agent. Its path
	// starts at the folder of this configuration.
	Notes string `yaml:"notes"`
	// Answers is the file with the true answers for the eval. Its path starts at
	// the folder of this configuration.
	Answers string `yaml:"answers"`
	// Facts is what the notes say. Load reads them.
	Facts string `yaml:"-"`
	// Regions names where the project is deployed.
	Regions []string `yaml:"regions"`
	// Test holds shell commands that must pass before a fix is proposed.
	Test             []string `yaml:"test"`
	ExcludePaths     []string `yaml:"exclude_paths"`
	ProductionGroups []string `yaml:"production_groups"`
}

// Limits caps what one run may do.
type Limits struct {
	// PullRequests is how many updates one run proposes in a repository. The most
	// urgent come first, and open pull requests count. Older ones stay open.
	PullRequests int `yaml:"pull_requests"`
	// AgentRuns is the most times the agent starts per repository in one run.
	AgentRuns int `yaml:"agent_runs"`
	// Parallel is how many repositories are handled at once.
	Parallel    int           `yaml:"parallel"`
	TestTimeout time.Duration `yaml:"test_timeout"`
	// MonthlyUSD is what all runs, answers to issues and evals of a calendar month
	// may spend on models together. Without it, only the other limits hold.
	MonthlyUSD *float64 `yaml:"monthly_usd"`
}

// Agent configures the fallback used when a plain version bump is not enough.
type Agent struct {
	Enabled bool   `yaml:"enabled"`
	Model   string `yaml:"model"`
	// Backup lists the models that take over, in this order, when the provider of
	// the one before fails.
	Backup []string `yaml:"backup"`
	// Attempts is how often the agent may try, seeing the test output each time.
	Attempts     int           `yaml:"attempts"`
	MaxBudgetUSD float64       `yaml:"max_budget_usd"`
	Timeout      time.Duration `yaml:"timeout"`
	// ReviewRounds is how often the agent works on what people ask for in one open
	// pull request. After that, a person has to. Zero turns it off.
	ReviewRounds int `yaml:"review_rounds"`
}

// AnswersReviews reports whether people can ask the agent to change an open pull
// request.
func (c Config) AnswersReviews() bool {
	return c.Mode == ModePullRequest && c.Agent.Enabled && c.Agent.ReviewRounds > 0
}

// Triage configures the agent that finds out which findings matter.
type Triage struct {
	Mode  TriageMode `yaml:"mode"`
	Model string     `yaml:"model"`
	// Backup is as in Agent.
	Backup []string `yaml:"backup"`
	// BackupWhenNotSure also asks the next model when an answer stays "not sure" or
	// without a proof. That costs more, so it is off.
	BackupWhenNotSure bool `yaml:"backup_when_not_sure"`
	// MaxBudgetUSD is the most that all questions of one run may cost together.
	MaxBudgetUSD float64 `yaml:"max_budget_usd"`
	// MaxQuestionUSD is the most that one question may cost, with all its attempts
	// and the second look.
	MaxQuestionUSD float64       `yaml:"max_question_usd"`
	Timeout        time.Duration `yaml:"timeout"`
	// SecondLook lets a second agent try to prove each answer wrong. It is off,
	// because nobody has measured yet what it costs and how many mistakes it finds.
	SecondLook bool `yaml:"second_look"`
	// SecondLookModel is who does that. Without it, the model that answers does.
	SecondLookModel string `yaml:"second_look_model"`
}

// Plan lets a lead agent decide in which order a whole run does its work, and how
// much money each job gets.
type Plan struct {
	Enabled bool `yaml:"enabled"`
	// Model is the one that plans. Without it, the triage model does.
	Model string `yaml:"model"`
	// MaxBudgetUSD is the most that planning may cost in one run. It is a part of
	// the triage budget, so a plan never makes a run more expensive.
	MaxBudgetUSD float64       `yaml:"max_budget_usd"`
	Timeout      time.Duration `yaml:"timeout"`
}

// AskFirst says which jobs of agents wait for the yes of a person. Without a rule,
// none does.
type AskFirst struct {
	Jobs []steer.Kind `yaml:"jobs"`
	// AboveUSD also covers every job that may cost more than this.
	AboveUSD float64 `yaml:"above_usd"`
	// Wait is how long a job waits for an answer before it is left out.
	Wait time.Duration `yaml:"wait"`
}

// AccessChecks lets agents look for places in the projects' own code that somebody can
// use who should not. No rule can know that.
type AccessChecks struct {
	// Enabled is off, because it is the most expensive thing that Mendwire does, and
	// nobody has measured yet how often the agents are right.
	Enabled bool `yaml:"enabled"`
	// MaxBudgetUSD is the most that all of it may cost in one run. It is not a part of
	// Triage.MaxBudgetUSD.
	MaxBudgetUSD float64 `yaml:"max_budget_usd"`
}

// TriageMode says how much the agent's answers count.
type TriageMode string

// Triage modes. Each one also does what the ones before it do.
const (
	TriageOff     TriageMode = "off"
	TriageWatch   TriageMode = "watch"   // answers are only in the run's summary
	TriageSuggest TriageMode = "suggest" // answers are also in issues and pull requests
	TriageLead    TriageMode = "lead"    // answers also decide what is fixed first
)

// Asks reports whether the agent runs.
func (m TriageMode) Asks() bool { return m != TriageOff }

// Shows reports whether answers appear outside the run's summary.
func (m TriageMode) Shows() bool { return m == TriageSuggest || m == TriageLead }

// Leads reports whether answers change what is fixed first.
func (m TriageMode) Leads() bool { return m == TriageLead }

// Team lets several agents work together on one question or one change. Their
// costs count together, against the limit that one agent has alone.
type Team struct {
	Enabled bool `yaml:"enabled"`
	// Helpers is the most agents that may join the first one, or 0 for as many as
	// it wants. The money and the time end the work in any case.
	Helpers int `yaml:"helpers"`
	// HelpersModel is the model of all agents but the first one. Without it, they
	// have the same.
	HelpersModel string `yaml:"helpers_model"`
	// Depth is how many levels of helpers there may be, or 0 for any number. With
	// 1, no helper can have helpers of its own.
	Depth int `yaml:"depth"`
	// Parallel is how many requests to the model run at the same time.
	Parallel int `yaml:"parallel"`
	// Memory keeps facts about a project for later runs.
	Memory bool `yaml:"memory"`
	// Graph lets the agents ask Graphify what calls what, if it is installed.
	Graph bool `yaml:"graph"`
}

// Tracker configures the issue kept for each advisory.
type Tracker struct {
	Repository string `yaml:"repository"`
	// AllowPublic permits a public tracker, which would show everyone which
	// repositories are still vulnerable.
	AllowPublic bool `yaml:"allow_public"`
	// NewIssues is the most issues opened in one run, most urgent first.
	NewIssues int       `yaml:"new_issues"`
	Deadlines Deadlines `yaml:"deadlines"`
}

// Deadlines says in how many days a vulnerability has to be out of a project.
// Zero means that there is no deadline.
type Deadlines struct {
	// Exploited is for vulnerabilities that attackers already use.
	Exploited int `yaml:"exploited"`
	Critical  int `yaml:"critical"`
	High      int `yaml:"high"`
}

// Days returns the days that a priority allows, or 0 without a deadline.
func (d Deadlines) Days(priority model.Severity, exploited bool) int {
	switch {
	case exploited:
		return d.Exploited
	case priority == model.SeverityCritical:
		return d.Critical
	case priority == model.SeverityHigh:
		return d.High
	}
	return 0
}

// Repository returns the settings of a configured repository.
func (c Config) Repository(name string) (Repository, bool) {
	index := slices.IndexFunc(c.Repositories, func(known Repository) bool { return strings.EqualFold(known.Name, name) })
	if index < 0 {
		return Repository{}, false
	}
	return c.Repositories[index], true
}

// Owner returns who looks after a repository, or "".
func (c Config) Owner(repository string) string {
	known, _ := c.Repository(repository)
	return known.Owner
}

// Date is a calendar day written as YYYY-MM-DD.
type Date struct{ time.Time }

// UnmarshalYAML implements yaml.BytesUnmarshaler.
func (d *Date) UnmarshalYAML(data []byte) error {
	text := string(bytes.Trim(bytes.TrimSpace(data), `"'`))
	parsed, err := time.Parse(time.DateOnly, text)
	if err != nil {
		return fmt.Errorf("%q is not a date like 2027-01-31", text)
	}
	d.Time = parsed
	return nil
}

// Default returns the configuration used when no file exists.
func Default() Config {
	return Config{
		Version: 1,
		Mode:    ModeReport,
		FailOn:  model.SeverityHigh.String(),
		Sources: Sources{OSV: true, ZeroWire: true, Vendor: true, KEV: true, EPSS: true},
		Limits: Limits{
			PullRequests: 5,
			AgentRuns:    3,
			Parallel:     4,
			TestTimeout:  15 * time.Minute,
		},
		Agent: Agent{
			Model:        "claude-sonnet-5-6",
			Attempts:     2,
			MaxBudgetUSD: 2,
			Timeout:      15 * time.Minute,
			ReviewRounds: 3,
		},
		Triage: Triage{
			Mode:           TriageOff,
			Model:          "claude-sonnet-5-6",
			MaxBudgetUSD:   2,
			MaxQuestionUSD: 1,
			Timeout:        10 * time.Minute,
		},
		Plan:         Plan{MaxBudgetUSD: 0.5, Timeout: 5 * time.Minute},
		AskFirst:     AskFirst{Wait: 10 * time.Minute},
		AccessChecks: AccessChecks{MaxBudgetUSD: 5},
		Graph:        true,
		Guides:       true,
		Team:         Team{Parallel: 3, Memory: true, Graph: true},
		Eval:         Eval{MaxBudgetUSD: EvalBudgets{Weekly: 20, Monthly: 20, Change: 20}},
		Tracker:      Tracker{NewIssues: 20, Deadlines: Deadlines{Exploited: 3, Critical: 7, High: 30}},
	}
}

// Threshold returns FailOn as a severity. Call it on a validated configuration.
func (c Config) Threshold() model.Severity {
	severity, err := model.ParseSeverity(c.FailOn)
	if err != nil {
		return model.SeverityLow // an unreadable threshold must not hide findings
	}
	return severity
}

// Eval configures the eval, which measures how well the triage agent answers.
// It runs for repositories that have an answers file.
type Eval struct {
	// MaxBudgetUSD is what one run may spend, by the kind of run. Without it, each
	// kind may spend $20.
	MaxBudgetUSD EvalBudgets `yaml:"max_budget_usd"`
	// Models are the models to measure, each of them alone. Mix stands for all that
	// triage uses together. Without any, it is what triage uses.
	Models []string `yaml:"models"`
	// Arms are the ways to answer that are compared. Without any, DefaultEvalArms.
	Arms []string `yaml:"arms"`
	// Plan compares the plan of a lead agent with the usual order of a run.
	Plan bool `yaml:"plan"`
}

// EvalBudgets is the most in dollars that a run of each kind may cost.
type EvalBudgets struct {
	Weekly  float64 `yaml:"weekly"`
	Monthly float64 `yaml:"monthly"`
	// Change is for a run on a pull request that changes the agent.
	Change float64 `yaml:"change"`
}

// EvalArms lists the arms that an eval knows, in the order of the report.
var EvalArms = []string{
	"always-not-sure", "no-code", "single", "single-no-notes", "single-graph", "single-guides", "single-second-look", "single-knowledge", "single-false-region", "single-corrections",
	"team", "team-graph", "team-memory", "team-poison",
}

// DefaultEvalArms are the arms of an eval that names none. Those about the guides, the
// second look, the organization, the regions and the corrections are not among them. Each
// arm costs money, and the last three need texts and labels that most answer files do not
// have.
var DefaultEvalArms = []string{"always-not-sure", "no-code", "single", "single-no-notes", "single-graph", "team", "team-graph", "team-memory", "team-poison"}

// EvalModels returns the models of the eval, or without any what triage uses.
func (c Config) EvalModels() []string {
	switch {
	case len(c.Eval.Models) > 0:
		return c.Eval.Models
	case c.Mixes():
		return []string{Mix}
	}
	return []string{c.Triage.Model}
}
