package cli

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/agent"
	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/httpx"
	"github.com/yezz123/mendwire/internal/pipeline"
	"github.com/yezz123/mendwire/internal/registry"
	"github.com/yezz123/mendwire/internal/scan"
	"github.com/yezz123/mendwire/internal/scanner"
	"github.com/yezz123/mendwire/internal/source"
	"github.com/yezz123/mendwire/internal/tracker"
	"github.com/yezz123/mendwire/internal/triage"
)

const (
	readTokenVariable  = "MENDWIRE_READ_TOKEN"  //nolint:gosec // the name of a variable
	writeTokenVariable = "MENDWIRE_WRITE_TOKEN" //nolint:gosec // the name of a variable
	// hereVariable is set by GitHub Actions to the repository of the workflow.
	hereVariable = "GITHUB_REPOSITORY"
	// teamVariable names the folder where a team of agents keeps what it knows.
	teamVariable = "MENDWIRE_TEAM_MEMORY"
	// journalVariable names the folder for the journals, or is "off".
	journalVariable = "MENDWIRE_JOURNAL"
)

func (a *App) http() *httpx.Client { return httpx.New("mendwire/" + Version()) }

// host connects the models of a configuration to the outside world.
func (a *App) host(cfg config.Config) agent.Host {
	return agent.Host{
		Config: cfg, Runner: a.Runner, HTTP: a.http(), Getenv: a.Getenv,
		Memory: a.teamMemory(), Log: a.logger(), Journal: a.notes,
	}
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
func (a *App) githubToken() string {
	return cmp.Or(a.Getenv("GITHUB_TOKEN"), a.Getenv("GH_TOKEN"))
}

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
		engine.Sources = append(engine.Sources, source.NewVendor(github.New(client, a.Endpoints.GitHub, a.githubToken()), watch))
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
	readToken := a.Getenv(readTokenVariable)
	return &pipeline.Pipeline{
		Config: cfg, Engine: a.engine(cfg), Runner: a.Runner, Images: registry.NewHub(a.http(), a.Endpoints.Hub),
		Agent:    &agent.Agent{Host: a.host(cfg)},
		Scanner:  &scanner.Scanner{Runner: a.Runner, Config: cfg.Scanners},
		Memory:   memory,
		CloneURL: a.cloneURL, ReadToken: readToken, Log: a.logger(), Checked: func(found bundle.Repository) { a.checked(cfg, found) },
		GitHub: github.New(a.http(), a.Endpoints.GitHub, cmp.Or(readToken, a.githubToken())),
	}
}

// triager connects the agent to the advisories and to the answers of earlier
// runs. It fails when no question could be asked, for example without a key.
func (a *App) triager(cfg config.Config, engine *scan.Engine, memory triage.Memory) (*triage.Triager, error) {
	if limit := cfg.Triage.MaxBudgetUSD; limit < triage.LeastBudget {
		return nil, fmt.Errorf("the cost limit of $%.2f is too low: a question needs at least $%.2f", limit, triage.LeastBudget)
	}
	reader := &agent.Reader{Host: a.host(cfg)}
	if err := reader.Ready(); err != nil {
		return nil, err
	}
	return &triage.Triager{
		Asker: reader, Model: cfg.Triage.Model, Budget: triage.NewBudget(cfg.Triage.MaxBudgetUSD),
		Details: source.Details(engine.Sources), Memory: memory, Now: time.Now,
	}, nil
}

// tracker connects to the issues. GitHub gives every workflow a token for its
// own repository, so only issues in another repository need the personal one.
// Outside a workflow the everyday token may be for something else.
func (a *App) tracker(cfg config.Config) (*tracker.Tracker, error) {
	name := cfg.Tracker.Repository
	if name == "" {
		return nil, errors.New("this needs tracker.repository in the configuration")
	}
	token := a.Getenv(writeTokenVariable)
	if here := a.Getenv(hereVariable); here == "" {
		token = cmp.Or(token, a.githubToken())
	} else if strings.EqualFold(here, name) {
		token = cmp.Or(a.githubToken(), token)
	}
	if token == "" {
		return nil, fmt.Errorf("no token for the issues in %s: set GITHUB_TOKEN in a workflow of that repository, or %s elsewhere", name, writeTokenVariable)
	}
	return &tracker.Tracker{GitHub: github.New(a.http(), a.Endpoints.GitHub, token), Config: cfg, Log: a.logger(), Now: time.Now}, nil
}
