// Package cli implements the mendwire command line.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/yezz123/mendwire/internal/agent"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/httpx"
	"github.com/yezz123/mendwire/internal/scan"
	"github.com/yezz123/mendwire/internal/source"
)

// Exit codes. A script can tell a vulnerable project from a check that could
// not finish.
const (
	ExitOK       = 0
	ExitFindings = 1
	ExitError    = 2
)

// errFindings ends a check that worked and found something.
var errFindings = errors.New("vulnerabilities found")

// App holds what the commands need from the outside world. Tests replace the
// fields.
type App struct {
	Stdout, Stderr io.Writer
	Getenv         func(string) string
	Runner         execx.Runner
	Endpoints      Endpoints
	// CacheDir keeps what is downloaded once, such as Trivy's database. Empty
	// means the cache folder of the user.
	CacheDir string
}

// Endpoints overrides the addresses of outside services. Empty fields mean the
// public ones.
type Endpoints struct {
	OSV, ZeroWire, CVE, KEV, EPSS, GitHub, Hub, Clone string
}

// New returns an App connected to the real process.
func New() *App {
	return &App{Stdout: os.Stdout, Stderr: os.Stderr, Getenv: os.Getenv, Runner: execx.System{}}
}

// Run executes one command line and returns the exit code.
func (a *App) Run(ctx context.Context, args []string) int {
	root := &cobra.Command{
		Use:   "mendwire",
		Short: "Find vulnerable dependencies, runtimes and images, and fix them",
		Long: "Mendwire checks a project or a container filesystem against OSV.dev, vendor advisories\n" +
			"and Cloudflare Zero Wire. From a central repository it also prepares tested fixes for\n" +
			"many projects and opens pull requests for people to review.",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.SetArgs(args)
	root.SetOut(a.Stdout)
	root.SetErr(a.Stderr)
	root.CompletionOptions.HiddenDefaultCmd = true
	root.AddCommand(
		a.checkCommand(), a.triageCommand(), a.fixCommand(), // for one project
		a.runCommand(), a.publishCommand(), a.digestCommand(), // for many
		a.modelsCommand(), a.configCommand(), a.versionCommand(),
	)

	err := root.ExecuteContext(ctx)
	switch {
	case err == nil:
		return ExitOK
	case errors.Is(err, errFindings):
		return ExitFindings
	default:
		fmt.Fprintf(a.Stderr, "mendwire: %v\n", err)
		return ExitError
	}
}

func (a *App) logger() *slog.Logger {
	return slog.New(slog.NewTextHandler(a.Stderr, &slog.HandlerOptions{
		ReplaceAttr: func(_ []string, attr slog.Attr) slog.Attr {
			if attr.Key == slog.TimeKey {
				return slog.Attr{} // CI logs already have timestamps
			}
			return attr
		},
	}))
}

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

// centralEngine builds the engine for the repositories in mendwire.yml. Here
// the file is the team's own, so it may turn Trivy on. A file that is found in
// a checked project may not: `check --trivy` does that.
func (a *App) centralEngine(cfg config.Config) *scan.Engine {
	engine := a.engine(cfg)
	if cfg.Trivy.Enabled {
		engine.Reporters = append(engine.Reporters, a.trivy(cfg.Trivy.Image))
	}
	return engine
}

// runEngine builds the engine for `run`. The central file may also turn on
// Gitleaks and zizmor there. They say nothing about a vulnerability, so
// `triage --issue` does not wait for them.
func (a *App) runEngine(cfg config.Config) *scan.Engine {
	engine := a.centralEngine(cfg)
	if cfg.Gitleaks.Enabled {
		engine.Inspectors = append(engine.Inspectors, a.gitleaks(cfg.Gitleaks.Image))
	}
	if cfg.Zizmor.Enabled {
		engine.Inspectors = append(engine.Inspectors, a.zizmor(cfg.Zizmor.Image))
	}
	return engine
}

// dockerVariables say which Docker to talk to. Tools get a short list of
// variables, and these are not on it.
var dockerVariables = []string{"DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH"}

// dockerEnv returns the variables that lead to the user's Docker.
func (a *App) dockerEnv() []string {
	var env []string
	for _, name := range dockerVariables {
		if value := a.Getenv(name); value != "" {
			env = append(env, name+"="+value)
		}
	}
	return env
}

// trivy returns what runs Trivy in a container. One of them serves a whole
// run, so the database is downloaded once.
func (a *App) trivy(image string) *source.TrivyScanner {
	scanner := &source.TrivyScanner{Runner: a.Runner, Image: image, Env: a.dockerEnv(), Log: a.logger()}
	cache := a.CacheDir
	if cache == "" {
		cache, _ = os.UserCacheDir() // without one, the scan says so
	}
	if cache != "" {
		scanner.CacheDir = filepath.Join(cache, "mendwire", "trivy")
	}
	return scanner
}

// gitleaks returns what runs Gitleaks in a container, to find secrets.
func (a *App) gitleaks(image string) *source.Gitleaks {
	return &source.Gitleaks{Runner: a.Runner, Image: image, Env: a.dockerEnv(), Log: a.logger()}
}

// zizmor returns what runs zizmor in a container, to find unsafe workflows.
func (a *App) zizmor(image string) *source.Zizmor {
	return &source.Zizmor{Runner: a.Runner, Image: image, Env: a.dockerEnv(), Log: a.logger()}
}

// safeImage refuses the image of a tool when it comes from a file in a checked
// project. Whoever wrote that file would choose a program that runs on this
// machine.
func safeImage(tool, image, standard, path string) error {
	if image != standard {
		return fmt.Errorf("%s names another %s image, %s; if you trust that file, add --config %s", path, tool, image, path)
	}
	return nil
}
