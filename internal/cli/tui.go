package cli

import (
	"cmp"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/charmbracelet/x/term"
	"github.com/spf13/cobra"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/dashboard"
	"github.com/yezz123/mendwire/internal/journal"
	"github.com/yezz123/mendwire/internal/scanner"
	"github.com/yezz123/mendwire/internal/steer"
	"github.com/yezz123/mendwire/internal/tui"
)

func (a *App) tuiCommand() *cobra.Command {
	var options dashboardOptions
	command := &cobra.Command{
		Use:     "tui",
		Aliases: []string{"ui"},
		Short:   "Look around and start commands in this terminal, with keys",
		Long: "Tui shows in this terminal what the dashboard shows in a browser: what waits for you, the\n" +
			"triage, the pull requests, the runs, the agents, the cost, the log and what is missing.\n" +
			"You can also start the other commands there, and turn the dashboard on and off.\n\n" +
			"Looking around changes nothing. What changes something or costs money asks you first,\n" +
			"and keeps the limits of your mendwire.yml. Press ? to see all keys, and q to leave.\n\n" +
			"It needs a terminal. For scripts, every other command works without one.",
		Args: cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			if !command.Flags().Changed("port") {
				options.port = -1
			}
			return a.tui(command.Context(), options)
		},
	}
	flags := command.Flags()
	flags.StringVarP(&options.configPath, "config", "c", "", "configuration file (default: mendwire.yml here, if there is one)")
	flags.StringVar(&options.app, "app", "", "folder with the built page of the dashboard (default: as for `mendwire dashboard`)")
	flags.IntVar(&options.port, "port", dashboardPort, "port for the dashboard; without this flag, another free one works too")
	return command
}

// tui shows the terminal UI. Without a named port, options.port is negative.
func (a *App) tui(ctx context.Context, options dashboardOptions) error {
	if !isTerminal(a.Stdin) || !isTerminal(a.Stdout) || a.Getenv("TERM") == "dumb" {
		return errors.New("this needs a terminal where you can press keys. `mendwire --help` lists the commands that work without one")
	}
	cfg, path, err := loadConfig(options.configPath, ".")
	if err != nil {
		return err
	}
	screen := a.screen(cfg, path, options)
	screen.Input, screen.Output = a.Stdin, a.Stdout
	return tui.Run(ctx, screen)
}

func isTerminal(stream any) bool {
	file, ok := stream.(*os.File)
	return ok && term.IsTerminal(file.Fd())
}

// screen connects the terminal UI to the commands.
func (a *App) screen(cfg config.Config, path string, options dashboardOptions) tui.Options {
	folder := a.journalFolder()
	quiet := a.printing(io.Discard) // nothing else may write on the screen
	source := quiet.source(cfg, folder)
	written := tui.Journal{On: a.Journal != "", TurnOn: func() error { return journal.Create(folder) }}
	if folder == "" {
		written = tui.Journal{Never: journalVariable + "=off turns it off."}
	}
	return tui.Options{
		Source: source, Version: Version(), Place: here(), Config: path, Still: a.Getenv("NO_COLOR") != "", Journal: written, Commands: startable(cfg, path, options.configPath),
		Start: func(ctx context.Context, args []string, output io.Writer, control *steer.Control) int {
			command := a.printing(output)
			command.Steer = control
			if _, err := os.Stat(folder); err == nil { // the person may have turned it on since
				command.Journal = folder
			}
			return command.Run(ctx, args)
		},
		Serve: func(ctx context.Context) (tui.Page, error) { return quiet.serveBeside(ctx, source, options) },
		Open:  quiet.open,
	}
}

// printing returns an App like this one that prints somewhere else.
func (a *App) printing(output io.Writer) *App {
	return &App{
		Stdout: output, Stderr: output, Getenv: a.Getenv, Runner: a.Runner, Endpoints: a.Endpoints,
		Journal: a.Journal, Apps: a.Apps, UseLogin: a.UseLogin,
	}
}

// serveBeside starts the dashboard, and goes on without waiting for its end.
func (a *App) serveBeside(ctx context.Context, source *dashboard.Source, options dashboardOptions) (tui.Page, error) {
	named := options.port >= 0
	if !named {
		options.port = dashboardPort
	}
	site, err := a.site(ctx, source, options)
	if err != nil && !named { // perhaps another dashboard has the port
		options.port = 0
		site, err = a.site(ctx, source, options)
	}
	if err != nil {
		return tui.Page{}, err
	}
	ctx, stop := context.WithCancel(ctx)
	ended := make(chan error, 1)
	go func() {
		defer stop()
		ended <- site.serve(ctx)
	}()
	return tui.Page{Address: site.address, Stop: stop, Ended: ended}, nil
}

// here names the current folder as people do.
func here() string {
	folder, err := os.Getwd()
	if err != nil {
		return "."
	}
	return fromHome(folder)
}

// fromHome shortens a path in the person's own folder.
func fromHome(folder string) string {
	home, err := os.UserHomeDir()
	if err != nil {
		return folder
	}
	if inside, err := filepath.Rel(home, folder); err == nil && filepath.IsLocal(inside) {
		return filepath.Join("~", inside)
	}
	return folder
}

const (
	groupProject      = "This folder"
	groupRepositories = "The repositories in mendwire.yml"
	groupSetup        = "Set up"
)

// startable lists what a person can start from the terminal UI. Nothing here
// raises a limit. A configuration file is passed on only when the person has
// named it, because a command trusts one that it only found less.
func startable(cfg config.Config, path, named string) []tui.Command {
	with := func(args ...string) []string {
		if named != "" {
			args = append(args, "--config", named)
		}
		return args
	}
	const costs = "This costs money when the model does. It stops at the cost limit of your configuration."
	missing := func(is bool, text string) string {
		if is {
			return text
		}
		return ""
	}
	noList := missing(len(cfg.Repositories) == 0, "It needs a mendwire.yml that lists repositories")
	run := []string{"This clones the repositories, and runs the tests of those that get updates. It writes nothing to GitHub."}
	if cfg.Triage.Mode.Asks() || cfg.Agent.Enabled {
		run = append(run, costs)
	}
	return []tui.Command{
		{
			Args: with("check"), Group: groupProject, Sign: "◎", Name: "Check",
			About: "Look for known vulnerabilities in this folder.",
		}, {
			Args: with("check", "--also", strings.ReplaceAll(scanner.Names(), " ", "")), Group: groupProject, Sign: "◉", Name: "Check the files too",
			About: "Also look for secrets, unsafe settings and mistakes in the project's own files. This needs Docker.",
		}, {
			Args: with("fix", "--dry-run"), Group: groupProject, Sign: "◇", Name: "Show the updates",
			About: "List the updates that would fix them, without making any.",
		}, {
			Args: with("fix"), Group: groupProject, Sign: "◆", Name: "Update",
			About: "Update what is vulnerable, with the project's own package manager.",
			Asks:  "This changes files in this folder, such as the lockfile. Nothing is committed, so you can look at the difference first.",
		}, {
			Args: with("triage"), Group: groupProject, Sign: "✦", Name: "Triage",
			About: "Ask an agent which vulnerabilities really affect this project.",
			Asks:  "An agent reads the code in this folder, and sends what it reads to whoever runs its model. It cannot change anything. " + costs,
		}, {
			Args: with("run"), Group: groupRepositories, Sign: "▸", Name: "Run",
			About: "Check every repository, and prepare tested updates.",
			Asks:  strings.Join(run, " "), Missing: noList,
		}, {
			Args: with("publish"), Group: groupRepositories, Sign: "⇡", Name: "Publish",
			About: "Send the results of the last run to GitHub.",
			Asks:  "This opens or updates pull requests and issues on GitHub, where others see them. It never merges.", Missing: noList,
		}, {
			Args: with("digest"), Group: groupRepositories, Sign: "≡", Name: "Summary of the week",
			About:   "Print what is open, late and solved. It posts nothing.",
			Missing: missing(cfg.Tracker.Repository == "", "It needs tracker.repository in mendwire.yml"),
		}, {
			Args: []string{"config", "validate", cmp.Or(path, "mendwire.yml")}, Group: groupSetup, Sign: "✓", Name: "Check mendwire.yml",
			About:   "List every mistake in the configuration.",
			Missing: missing(path == "", "There is no mendwire.yml in this folder"),
		}, {
			Args: with("models"), Group: groupSetup, Sign: "○", Name: "Models",
			About: "List the models that the agents can use, and what they cost.",
		}, {
			Args: []string{"access", "create-app"}, Group: groupSetup, Sign: "+", Name: "Create a GitHub App",
			About: "Make a GitHub App of your own, so that Mendwire can open pull requests.",
			Asks:  "This opens a page in your browser that leads to GitHub. Nothing exists until you confirm it there. The key stays on this computer.",
		},
	}
}
