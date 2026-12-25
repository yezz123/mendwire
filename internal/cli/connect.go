package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"time"

	"github.com/yezz123/mendwire/internal/access"
	"github.com/yezz123/mendwire/internal/agent"
	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/httpx"
	"github.com/yezz123/mendwire/internal/memory"
	"github.com/yezz123/mendwire/internal/pipeline"
	"github.com/yezz123/mendwire/internal/registry"
	"github.com/yezz123/mendwire/internal/scan"
	"github.com/yezz123/mendwire/internal/scanner"
	"github.com/yezz123/mendwire/internal/source"
	"github.com/yezz123/mendwire/internal/tracker"
	"github.com/yezz123/mendwire/internal/triage"
)

const (
	readTokenVariable  = access.ReadVariable
	writeTokenVariable = access.WriteVariable
	hereVariable       = access.HereVariable
	// teamVariable names the folder where a team of agents keeps what it knows.
	teamVariable = "MENDWIRE_TEAM_MEMORY"
	// These hold the address of the database for that knowledge, with a user and a
	// password. The first one is enough to read.
	memoryReadVariable  = "MENDWIRE_MEMORY_READ_URL"
	memoryWriteVariable = "MENDWIRE_MEMORY_WRITE_URL"
	// memoryCAVariable names a file with the certificate of the database's own
	// authority.
	memoryCAVariable = "MENDWIRE_MEMORY_CA"
	// journalVariable names the folder for the journals, or is "off".
	journalVariable = "MENDWIRE_JOURNAL"
)

// refuseDatabase fails when this process could reach the database. It is for the
// commands that run or read the code of projects: that code must not get to the
// facts about all the other projects.
func (a *App) refuseDatabase() error {
	for _, variable := range []string{memoryReadVariable, memoryWriteVariable} {
		if a.Getenv(variable) != "" {
			return fmt.Errorf("%s is set: this command handles project code, so keep the address of the database in the jobs of `mendwire memory`", variable)
		}
	}
	return nil
}

func (a *App) http() *httpx.Client { return httpx.New("mendwire/" + Version()) }

func (a *App) github(token string) *github.Client {
	return github.New(a.http(), a.Endpoints.GitHub, token)
}

// keys finds the tokens for GitHub. One command shares them.
func (a *App) keys() *access.Keys {
	if a.found == nil {
		a.found = a.newKeys()
	}
	return a.found
}

// newKeys forgets what was found before, such as that gh has no login.
func (a *App) newKeys() *access.Keys {
	return &access.Keys{Getenv: a.Getenv, Runner: a.Runner, GitHub: a.github, Apps: a.Apps, UseLogin: a.UseLogin}
}

// readToken returns the token for the repositories of an owner that can only
// read, or "" when they have to be public.
func (a *App) readToken(ctx context.Context, owner string) (string, error) {
	key, err := a.keys().Read(ctx, owner)
	return key.Token, err
}

// host connects the models of a configuration to the outside world. It has to come
// before anything that runs the code of a project, because it reads what people
// decided from a folder that such code can reach. Only a team with a memory needs that.
func (a *App) host(cfg config.Config) agent.Host {
	host := agent.Host{
		Config: cfg, Runner: a.Runner, HTTP: a.http(), Getenv: a.Getenv,
		Memory: a.teamMemory(), Log: a.logger(), Journal: a.notes, Steer: a.Steer, Purse: a.purse,
	}
	if host.Remembers() {
		host.Decisions = memory.DecisionsIn(host.Memory, namesOf(cfg), time.Now())
	}
	return host
}

// teamMemory returns the folder for a team's memory, or "" when this computer has
// no place for it. It is never in a checkout, where a stranger could write it.
func (a *App) teamMemory() string {
	if dir := a.Getenv(teamVariable); dir != "" {
		if dir, err := filepath.Abs(dir); err == nil {
			return dir
		}
	}
	dir, err := os.UserCacheDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "mendwire", "team")
}

// githubToken returns the everyday token of a workflow or of the gh command. It
// reads public advisories, and the issues of the workflow's own repository.
func (a *App) githubToken() string { return a.keys().Everyday().Token }

func (a *App) cloneURL(name string) string {
	return cmp.Or(a.Endpoints.Clone, "https://github.com/") + name + ".git"
}

// engine builds the scan engine a configuration describes.
func (a *App) engine(cfg config.Config) *scan.Engine {
	client := a.http()
	engine := &scan.Engine{PrivatePackages: cfg.PrivatePackages, Ignore: cfg.IgnoredIn("")}
	if cfg.Sources.OSV {
		engine.Sources = append(engine.Sources, source.NewOSV(client, a.Endpoints.OSV))
	}
	if cfg.Sources.ZeroWire {
		engine.Sources = append(engine.Sources, source.NewZeroWire(client, a.Endpoints.ZeroWire, a.Endpoints.CVE))
	}
	if cfg.Sources.Vendor {
		watch := append(append([]config.Watch{}, source.DefaultWatch...), cfg.Watch...)
		engine.Sources = append(engine.Sources, source.NewVendor(a.github(a.githubToken()), watch))
	}
	if cfg.Sources.KEV {
		engine.Enrichers = append(engine.Enrichers, source.NewKEV(client, a.Endpoints.KEV))
	}
	if cfg.Sources.EPSS {
		engine.Enrichers = append(engine.Enrichers, source.NewEPSS(client, a.Endpoints.EPSS))
	}
	return engine
}

// pipeline connects what looks at the configured repositories. It gets no token
// that can write.
func (a *App) pipeline(cfg config.Config, memory *pipeline.Memory) *pipeline.Pipeline {
	return &pipeline.Pipeline{
		Config: cfg, Engine: a.engine(cfg), Runner: a.Runner, Images: registry.NewHub(a.http(), a.Endpoints.Hub),
		Agent:    &agent.Agent{Host: a.host(cfg)},
		Scanner:  &scanner.Scanner{Runner: a.Runner, Config: cfg.Scanners},
		Memory:   memory,
		Steer:    a.Steer,
		CloneURL: a.cloneURL, ReadToken: a.readToken, Log: a.logger(), Checked: func(found bundle.Repository) { a.checked(cfg, found) },
		GitHub: a.github(a.githubToken()).With(a.readToken),
	}
}

// triager connects the agent to the advisories and to the answers of earlier
// runs. It fails when no question could be asked, for example without a key.
func (a *App) triager(cfg config.Config, engine *scan.Engine, memory triage.Memory) (*triage.Triager, error) {
	budget, err := a.budget(cfg.Triage.MaxBudgetUSD, cfg.Triage.MaxQuestionUSD)
	if err != nil {
		return nil, err
	}
	reader := &agent.Reader{Host: a.host(cfg)}
	if err := reader.Ready(); err != nil {
		return nil, err
	}
	a.warnUntested(cfg, forTriage(cfg))
	triager := &triage.Triager{
		Asker: reader, Models: cfg.Triage.Models(), BackupWhenNotSure: cfg.Triage.BackupWhenNotSure, Budget: budget,
		Details: source.Details(engine.Sources), Memory: memory, Now: time.Now, Steer: a.Steer,
	}
	if cfg.Triage.SecondLook {
		triager.Doubter = reader
	}
	return triager, nil
}

// budget returns what some questions may cost together, and each of them alone.
func (a *App) budget(limit, question float64) (*triage.Budget, error) {
	if limit < triage.LeastBudget || math.IsNaN(limit) { // YAML knows .nan, and nothing is more than that
		return nil, fmt.Errorf("the cost limit of $%.2f is too low: a question needs at least $%.2f", limit, triage.LeastBudget)
	}
	budget := triage.NewBudget(limit)
	budget.Purse = a.purse
	return budget, budget.LimitQuestion(question)
}

// explorer makes what looks for missing access checks. A second agent always doubts
// what the first one finds, whatever triage.second_look says.
func (a *App) explorer(cfg config.Config, budget *triage.Budget) *triage.Explorer {
	agents := &agent.Explorer{Host: a.host(cfg)}
	return &triage.Explorer{
		Lead: agents, Judge: &triage.Judge{
			Asker: agents, Doubter: agents, Models: cfg.Triage.Models(), BackupWhenNotSure: cfg.Triage.BackupWhenNotSure, Budget: budget, Now: time.Now, Steer: a.Steer,
		},
	}
}

// judge makes what asks the same model about a project's own code. Both share the
// cost limit. Without a memory, nothing is reused.
func (a *App) judge(cfg config.Config, triager *triage.Triager, memory triage.CodeMemory) *triage.Judge {
	reader := &agent.Reader{Host: a.host(cfg)}
	judge := &triage.Judge{
		Asker: reader, Models: triager.Models, BackupWhenNotSure: triager.BackupWhenNotSure, Budget: triager.Budget, Memory: memory, Now: triager.Now, Steer: a.Steer,
	}
	if cfg.Triage.SecondLook {
		judge.Doubter = reader
	}
	return judge
}

// tracker connects to the issues.
func (a *App) tracker(ctx context.Context, cfg config.Config) (*tracker.Tracker, error) {
	name := cfg.Tracker.Repository
	if name == "" {
		return nil, errors.New("this needs tracker.repository in the configuration")
	}
	key, err := a.keys().Issues(ctx, name)
	if err != nil {
		return nil, err
	}
	if key.Token == "" {
		return nil, fmt.Errorf("no token for the issues in %s: set GITHUB_TOKEN in a workflow of that repository, or %s elsewhere", name, writeTokenVariable)
	}
	return &tracker.Tracker{GitHub: a.github(key.Token), Config: cfg, Log: a.logger(), Now: time.Now, Patience: a.Patience}, nil
}
