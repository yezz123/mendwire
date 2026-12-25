// Package agent asks a language model to adapt a project when an update breaks
// it, and to find out whether a vulnerability affects a project.
//
// Models from Anthropic run in Claude Code. Mendwire itself runs all others,
// with a few tools for files, and can let several of them work as a team. Either
// way the model can only reach files inside the checkout. It has no shell and no
// network, so Mendwire runs package managers and tests itself and shows the model
// the output. Advisories and test output are outside text, so what the model
// changes or answers is checked afterwards rather than trusted.
//
// What the model should do is written down in the skills folder.
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/fix"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/httpx"
	"github.com/yezz123/mendwire/internal/journal"
	"github.com/yezz123/mendwire/internal/llm"
	"github.com/yezz123/mendwire/internal/memory"
	"github.com/yezz123/mendwire/internal/proposal"
	"github.com/yezz123/mendwire/internal/redact"
	"github.com/yezz123/mendwire/internal/spend"
	"github.com/yezz123/mendwire/internal/traces"
	"github.com/yezz123/mendwire/internal/triage"
	"github.com/yezz123/mendwire/skills"
)

// KeyVariable is the environment variable with the API key for Anthropic.
const KeyVariable = "ANTHROPIC_API_KEY"

// ErrUnavailable is in the error of a model that did no work, for example
// because its provider is down or refuses the key.
var ErrUnavailable = errors.New("the model cannot be used now")

// ErrNoMoney is in the error of an agent that did not start, because too little is
// left of what the month may cost. It did no work, so it is also ErrUnavailable.
var ErrNoMoney = fmt.Errorf("%w: too little is left of this month's money for AI", ErrUnavailable)

// Host is what a model needs to run.
type Host struct {
	// Config says which model does what, and who runs it.
	Config config.Config
	// Runner starts Claude Code.
	Runner execx.Runner
	// HTTP reaches all other providers.
	HTTP *httpx.Client
	// Getenv finds the API keys. A key only goes to its own provider.
	Getenv func(string) string
	// Memory is the folder with the facts that teams learned about projects.
	// Without it, a team remembers nothing.
	Memory string
	// Decisions is what people decided about the projects. Nothing in a project shows
	// that a decision is true, so they are read before the code of any project runs,
	// and those in Memory do not count.
	Decisions memory.Decisions
	// Plant holds facts that a team gets as if they were in its memory. They can
	// have a quote in place of a proof. They are checked like all others, and never
	// saved. Only an eval sets them. A team without a memory cannot take them.
	Plant []memory.Fact
	// Log hears when the memory does not work, which never stops a team. It may be
	// nil.
	Log *slog.Logger
	// Trace, when set, gets a record of every team that runs.
	Trace *Trace
	// Journal, when set, gets the progress and the tokens of every agent.
	Journal *journal.Journal
	// Purse, when set, hears what every job cost. Changes take their money from it,
	// and questions from their own budget, which can have the same purse.
	Purse *spend.Purse
}

// ready explains why a model cannot run, or returns nil. On a developer's
// computer Claude Code may be logged in, and then needs no key. In CI, where
// every service sets the variable CI, nobody is.
func (h Host) ready(name string) error {
	model, err := h.Config.FindModel(name)
	switch {
	case err != nil:
		return fmt.Errorf("the model %w", err)
	case h.Config.Team.Enabled && model.Provider.Name == config.Anthropic:
		return config.WorksAlone(name)
	case h.Config.Team.Enabled && !h.Runner.Available(teamProgram):
		return errors.New("the team of agents is turned on, but its program " + teamProgram + " is not installed")
	case model.Provider.Name != config.Anthropic:
		if key := model.Provider.Key; key != "" && h.Getenv(key) == "" {
			return fmt.Errorf("%s is not set, and %s needs it", key, model)
		}
		return nil
	case h.Getenv("CI") != "" && h.Getenv(KeyVariable) == "":
		return errors.New(KeyVariable + " is not set")
	case !h.Runner.Available(program):
		return errors.New("the claude command is not installed")
	}
	return nil
}

// job is one piece of work for a model.
type job struct {
	model, dir string
	repository string // the name of the project; it may be empty
	subject    string // the package that it is about
	skill      string // the name of the instructions
	data       any    // the task itself, which goes through JSON
	edit       bool   // whether the model may change files
	private    bool   // whether GitHub said that the repository is private
	blind      bool   // whether the model has no tools to read the project
	shown      bool   // whether the task has the code itself, so that the model may answer at once
	budgetUSD  float64
	timeout    time.Duration
	// schema asks for an answer in this JSON Schema, and accept reads it. Without
	// them the answer is a text.
	schema string
	accept func(answer json.RawMessage) error
	notes  *journal.Work // may be nil
	steps  *steps        // may be nil
	tally  *tally        // may be nil
}

// Result is what came out. The cost is set also when the work fails.
type Result struct {
	Summary string // the model's last message
	CostUSD float64
}

func (h Host) do(ctx context.Context, work job) (Result, error) {
	model, err := h.Config.FindModel(work.model)
	if err != nil {
		return Result{}, fmt.Errorf("the model %w", err)
	}
	switch {
	case model.Provider.Name == config.Anthropic:
		return h.record(ctx, "claude", model, work, h.runClaude)
	case h.Config.Team.Enabled:
		return h.record(ctx, "team", model, work, h.runTeam)
	}
	return h.record(ctx, "agent", model, work, h.runLoop)
}

type way func(ctx context.Context, model config.Model, work job) (Result, error)

// record does the work in one of the ways, and writes that down in the journal. A
// person who wants it can also see each step.
func (h Host) record(ctx context.Context, name string, model config.Model, work job, do way) (Result, error) {
	work.notes = h.Journal.Begin(journal.Job{
		Kind: work.skill, Repository: work.repository, Subject: work.subject, Model: model.String(), Runs: name, BudgetUSD: work.budgetUSD,
	})
	_, span := traces.Begin(ctx, work.repository, work.skill+": "+work.subject)
	var taken json.RawMessage
	if work.steps = newSteps(span); work.steps != nil {
		span.Set(traces.Given, work.data)
		span.Note("runs", name)
		span.Note("model", model.String())
		span.Note("budget_usd", work.budgetUSD)
		if accept := work.accept; accept != nil {
			work.accept = func(answer json.RawMessage) error {
				err := accept(answer)
				if err == nil {
					taken = answer
				}
				return err
			}
		}
	}
	work.tally = &tally{}
	result, err := do(ctx, model, work)
	spent := work.spent(model, result, err)
	h.Purse.Add(spent)
	work.notes.End(result.CostUSD, spent.Unknown, err)
	work.steps.end(result, taken, err)
	return result, err
}

// tally counts the tokens of all agents that work on one job.
type tally struct {
	mu     sync.Mutex
	tokens llm.Usage
}

// turn writes down what an agent took for one or more answers of its model.
func (j job) turn(done journal.Turn) {
	j.notes.Turn(done)
	if j.tally != nil {
		j.tally.mu.Lock()
		defer j.tally.mu.Unlock()
		j.tally.tokens.Add(done.Usage)
	}
}

// spent says what the job cost. A provider can report $0 for a model that is not
// free, for example a gateway that uses a key of the user's own. Only a price in
// the configuration tells the two apart.
func (j job) spent(model config.Model, result Result, err error) spend.Job {
	j.tally.mu.Lock()
	defer j.tally.mu.Unlock()
	worked := err == nil || j.tally.tokens != (llm.Usage{})
	return spend.Job{
		Repository: j.repository, Kind: j.skill, Subject: j.subject, Model: model.String(), USD: result.CostUSD, Tokens: j.tally.tokens, Failed: err != nil,
		Unknown: worked && result.CostUSD == 0 && model.Provider.Name != config.Anthropic && !llm.Free(model),
	}
}

// task writes down what the model has to work on. Everything from outside goes
// through JSON, which keeps it apart from the instructions.
func (j job) task() string {
	encoded, err := json.MarshalIndent(j.data, "", "  ")
	if err != nil { // plain strings always encode
		panic(err)
	}
	return "# The task\n\n" + string(encoded) + "\n"
}

// Agent changes code.
type Agent struct{ Host }

// Remembers reports whether a team of agents reads the facts that earlier teams
// learned about a repository.
func (h Host) Remembers() bool {
	return h.Config.Team.Enabled && h.Config.Team.Memory && h.Memory != ""
}

// Ready explains why the agent cannot run, or returns nil.
func (a *Agent) Ready() error {
	if !a.Config.Agent.Enabled {
		return errors.New("the agent is turned off")
	}
	return a.ready(a.Config.Agent.Model)
}

// change lets the agent edit a checkout once. The files in closed hold secrets,
// so it sees a notice in their place. It only starts with all the money that it may
// cost, because half a repair helps nobody.
func (a *Agent) change(ctx context.Context, work job, closed []string, urgent bool) (Result, error) {
	project, err := triage.Open(work.dir, closed)
	if err != nil {
		return Result{}, err
	}
	settings := a.Config.Agent
	if a.Purse.Take(settings.MaxBudgetUSD, settings.MaxBudgetUSD, urgent) == 0 {
		a.Purse.Refuse()
		return Result{}, errors.Join(ErrNoMoney, project.Close())
	}
	work.model, work.edit, work.budgetUSD, work.timeout = settings.Model, true, settings.MaxBudgetUSD, settings.Timeout
	result, err := a.do(ctx, work)
	a.Purse.Return(settings.MaxBudgetUSD - result.CostUSD)
	result.Summary = redact.Text(result.Summary)
	return result, errors.Join(err, project.Close())
}

// Task is an update that did not work.
type Task struct {
	// Repository names the project, for what a team remembers about it.
	Repository string
	Dir        string
	// Closed lists files with secrets, which the agent must not see.
	Closed  []string
	Plan    fix.Plan
	Outcome fix.Outcome
	// Failure is the output of the command that failed.
	Failure string
	// Notes and Organization hold facts that people wrote down about the project
	// and about all projects.
	Notes, Organization string
	// PrivateRepository is true only when GitHub said that the repository is
	// private. Without it a team gets no facts, because the pull request is public
	// and the lead could repeat a fact there that came from a private text.
	PrivateRepository bool
	// Urgent lets the agent use the part of the month's money that is kept for this.
	Urgent bool
}

// Run lets the agent repair the update.
func (a *Agent) Run(ctx context.Context, task Task) (Result, error) {
	type vulnerability struct {
		ID, Summary, Severity, Installed, FixedIn, File string
	}
	const maxListed = 20
	data := struct {
		Package, Ecosystem, UpdateTo string
		Files                        []string
		Vulnerabilities              []vulnerability
		StillVulnerable              []string
		CommandsRun                  []string
		UpdateProblem                string
		FailureOutput                string
		Notes, Organization          string `json:",omitempty"`
	}{
		Package: task.Plan.Name, Ecosystem: task.Plan.Ecosystem, UpdateTo: strings.Join(task.Plan.Wanted(), ", "),
		CommandsRun: task.Outcome.Commands, UpdateProblem: task.Outcome.Detail, FailureOutput: task.Failure,
		Notes: redact.Text(task.Notes), Organization: redact.Text(task.Organization),
	}
	for _, target := range task.Plan.Targets {
		data.Files = append(data.Files, target.Path)
	}
	for _, finding := range task.Plan.Findings[:min(len(task.Plan.Findings), maxListed)] {
		data.Vulnerabilities = append(data.Vulnerabilities, vulnerability{
			finding.Advisory.ID, finding.Advisory.Summary, finding.Advisory.Severity.String(),
			finding.Component.Version, finding.FixedVersion, finding.Component.Path,
		})
	}
	for _, finding := range task.Outcome.Remaining[:min(len(task.Outcome.Remaining), maxListed)] {
		data.StillVulnerable = append(data.StillVulnerable, finding.Component.String()+" in "+finding.Component.Path)
	}
	return a.change(ctx, job{dir: task.Dir, repository: task.Repository, subject: task.Plan.Name, skill: skills.Repair, data: data, private: task.PrivateRepository}, task.Closed, task.Urgent)
}

// ReviewTask is an open pull request in which people asked for something.
type ReviewTask struct {
	Repository string // as in Task
	Dir        string // a checkout of the pull request
	Closed     []string
	Plan       fix.Plan
	Asks       []proposal.Ask
	// Change is what the pull request changes, as patches, and LeftOut names files
	// whose change is not in it.
	Change  []github.ChangedFile
	LeftOut []string
	// Failure is the output of the tests, if they fail in the pull request.
	Failure             string
	Notes, Organization string // as in Task
	PrivateRepository   bool   // as in Task
	Urgent              bool   // as in Task
}

// Review lets the agent change an open pull request, or answer why not.
func (a *Agent) Review(ctx context.Context, task ReviewTask) (Result, error) {
	type line struct {
		File        string
		Line        int `json:",omitempty"`
		Change      string
		WhatTheySay string
	}
	type wish struct {
		WhatTheySay string `json:",omitempty"`
		OnLines     []line `json:",omitempty"`
		Incomplete  bool   `json:",omitempty"`
	}
	type patch struct{ File, Patch string }
	type vulnerability struct{ ID, Summary, FixedIn string }
	const maxListed = 20
	data := struct {
		Package, Ecosystem, UpdateTo string
		TemporaryWorkaround          bool `json:",omitempty"`
		Vulnerabilities              []vulnerability
		Wishes                       []wish
		Change                       []patch
		ChangeAlsoIn                 []string `json:",omitempty"`
		FailureOutput                string   `json:",omitempty"`
		Notes, Organization          string   `json:",omitempty"`
	}{
		Package: task.Plan.Name, Ecosystem: task.Plan.Ecosystem, UpdateTo: strings.Join(task.Plan.Wanted(), ", "), TemporaryWorkaround: task.Plan.Workaround,
		ChangeAlsoIn: task.LeftOut, FailureOutput: task.Failure,
		Notes: redact.Text(task.Notes), Organization: redact.Text(task.Organization),
	}
	for _, finding := range task.Plan.Findings[:min(len(task.Plan.Findings), maxListed)] {
		data.Vulnerabilities = append(data.Vulnerabilities, vulnerability{finding.Advisory.ID, finding.Advisory.Summary, finding.FixedVersion})
	}
	for _, file := range task.Change {
		data.Change = append(data.Change, patch{file.Name, file.Patch})
	}
	for _, ask := range task.Asks { // without the names of the people
		next := wish{WhatTheySay: ask.Text, Incomplete: ask.Cut}
		for _, on := range ask.Lines {
			next.OnLines = append(next.OnLines, line{File: on.File, Line: on.Line, Change: on.Change, WhatTheySay: on.Text})
		}
		data.Wishes = append(data.Wishes, next)
	}
	return a.change(ctx, job{dir: task.Dir, repository: task.Repository, subject: task.Plan.Name, skill: skills.Review, data: data, private: task.PrivateRepository}, task.Closed, task.Urgent)
}

// WorkaroundTask is a vulnerability that no update resolves yet.
type WorkaroundTask struct {
	Repository string // as in Task
	Dir        string
	Closed     []string
	Plan       fix.Plan
	// Answer says how the vulnerability affects the project.
	Answer triage.Answer
	// Failure is the output of the tests after the agent's last attempt.
	Failure             string
	Notes, Organization string // as in Task
	PrivateRepository   bool   // as in Task
	Urgent              bool   // as in Task
}

// Workaround lets the agent make a small temporary change.
func (a *Agent) Workaround(ctx context.Context, task WorkaroundTask) (Result, error) {
	finding := task.Plan.Findings[0]
	data := struct {
		Vulnerability, Summary, Package string
		Versions                        []string
		HowItAffectsTheProject          string
		Where                           []triage.Proof
		FailureOutput                   string `json:",omitempty"`
		Notes, Organization             string `json:",omitempty"`
	}{
		finding.Advisory.ID, finding.Advisory.Summary, task.Plan.Name, task.Plan.From(), task.Answer.Reason, task.Answer.Proof, task.Failure,
		redact.Text(task.Notes), redact.Text(task.Organization),
	}
	return a.change(ctx, job{dir: task.Dir, repository: task.Repository, subject: task.Plan.Name, skill: skills.Workaround, data: data, private: task.PrivateRepository}, task.Closed, task.Urgent)
}
