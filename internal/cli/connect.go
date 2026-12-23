package cli

import (
	"fmt"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/agent"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/httpx"
	"github.com/yezz123/mendwire/internal/scan"
	"github.com/yezz123/mendwire/internal/source"
	"github.com/yezz123/mendwire/internal/tracker"
	"github.com/yezz123/mendwire/internal/triage"
)

const (
	readTokenVariable  = "MENDWIRE_READ_TOKEN"  //nolint:gosec // the name of a variable
	writeTokenVariable = "MENDWIRE_WRITE_TOKEN" //nolint:gosec // the name of a variable
	// hereVariable is set by GitHub Actions to the repository of the workflow.
	hereVariable = "GITHUB_REPOSITORY"
)

func (a *App) http() *httpx.Client { return httpx.New("mendwire/" + Version()) }

// host connects the models of a configuration to the outside world.
func (a *App) host(cfg config.Config) agent.Host {
	return agent.Host{Config: cfg, Runner: a.Runner, HTTP: a.http(), Getenv: a.Getenv}
}

// readToken returns the token used to read public advisories, if there is one.
func (a *App) readToken() string {
	if token := a.Getenv("GITHUB_TOKEN"); token != "" {
		return token
	}
	return a.Getenv("GH_TOKEN")
}

func (a *App) cloneURL(name string) string {
	base := a.Endpoints.Clone
	if base == "" {
		base = "https://github.com/"
	}
	return base + name + ".git"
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
		engine.Sources = append(engine.Sources, source.NewVendor(github.New(client, a.Endpoints.GitHub, a.readToken()), watch))
	}
	if cfg.Sources.KEV {
		engine.Enrichers = append(engine.Enrichers, source.NewKEV(client, a.Endpoints.KEV))
	}
	if cfg.Sources.EPSS {
		engine.Enrichers = append(engine.Enrichers, source.NewEPSS(client, a.Endpoints.EPSS))
	}
	return engine
}

// triager connects the agent to the advisories and to the answers of earlier
// runs.
func (a *App) triager(cfg config.Config, engine *scan.Engine, asker triage.Asker, memory triage.Memory) *triage.Triager {
	triager := &triage.Triager{Asker: asker, Model: cfg.Triage.Model, Budget: triage.NewBudget(cfg.Triage.MaxBudgetUSD), Memory: memory, Now: time.Now}
	triager.Details = source.Details(engine.Sources)
	return triager
}

// tracker connects to the issues. GitHub gives every workflow a token for its
// own repository, so only issues in another repository need the personal one.
func (a *App) tracker(cfg config.Config) (*tracker.Tracker, error) {
	token := a.readToken()
	here := a.Getenv(hereVariable)
	if token == "" || here != "" && !strings.EqualFold(here, cfg.Tracker.Repository) {
		token = a.Getenv(writeTokenVariable)
	}
	if token == "" {
		return nil, fmt.Errorf("no token for the issues in %s: set GITHUB_TOKEN in a workflow of that repository, or %s elsewhere", cfg.Tracker.Repository, writeTokenVariable)
	}
	client := github.New(a.http(), a.Endpoints.GitHub, token)
	return &tracker.Tracker{GitHub: client, Config: cfg, Log: a.logger(), Now: time.Now}, nil
}
