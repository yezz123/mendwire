// Package cli implements the mendwire command line.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"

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

var (
	// errFindings ends a check that worked and found something.
	errFindings = errors.New("vulnerabilities found")
	// errShown ends a command that has already said what went wrong.
	errShown = errors.New("see the message above")
)

// App holds what the commands need from the outside world. Tests replace the
// fields.
type App struct {
	Stdout, Stderr io.Writer
	Getenv         func(string) string
	Runner         execx.Runner
	Endpoints      Endpoints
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
		Version:       Version(),
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.SetArgs(args)
	root.SetOut(a.Stdout)
	root.SetErr(a.Stderr)
	root.SetVersionTemplate(versionText())
	root.CompletionOptions.HiddenDefaultCmd = true
	root.AddCommand(
		a.checkCommand(), a.triageCommand(), a.fixCommand(), // for one project
		a.runCommand(), a.publishCommand(), a.digestCommand(), // for many
		a.modelsCommand(), a.configCommand(), a.versionCommand(),
		a.actionCommand(),
	)

	err := root.ExecuteContext(ctx)
	switch {
	case err == nil:
		return ExitOK
	case errors.Is(err, errFindings):
		return ExitFindings
	case errors.Is(err, errShown):
		return ExitError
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
