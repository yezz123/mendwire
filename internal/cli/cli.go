// Package cli implements the mendwire command line.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"slices"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/yezz123/mendwire/internal/access"
	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/journal"
	"github.com/yezz123/mendwire/internal/report"
	"github.com/yezz123/mendwire/internal/spend"
	"github.com/yezz123/mendwire/internal/steer"
	"github.com/yezz123/mendwire/internal/traces"
	"github.com/yezz123/mendwire/internal/trial"
)

// Exit codes. A script can tell a vulnerable project from a command that could
// not finish.
const (
	ExitOK       = 0
	ExitFindings = 1
	ExitError    = 2
)

var (
	// errFindings ends a command that worked, while the project is vulnerable.
	errFindings = errors.New("vulnerabilities found")
	// errShown ends a command that has already said what went wrong.
	errShown = errors.New("see the message above")
)

// App holds what the commands need from the outside world. Tests replace the
// fields.
type App struct {
	// Stdin is only for the terminal UI. All other commands ask nothing.
	Stdin          io.Reader
	Stdout, Stderr io.Writer
	Getenv         func(string) string
	Runner         execx.Runner
	Endpoints      Endpoints
	// Journal is the folder for the journals of the commands. Empty means that
	// nothing is written down.
	Journal string

	// Apps is the folder with the GitHub Apps. Empty means that there are none.
	Apps string
	// Tests is the file that remembers which models passed `mendwire models test`. It
	// is empty when this computer has no place for it.
	Tests string

	// UseLogin allows the login of the gh command. Only New sets it, so that no
	// test acts as the person who runs it.
	UseLogin bool

	// Steer lets the person who watches a command steer its agents. Only the terminal
	// UI sets it.
	Steer *steer.Control

	// Patience is how long a change of the costs waits before it looks whether
	// another job has overwritten it.
	Patience time.Duration

	notes  *journal.Journal // of the command that runs; it may be nil
	purse  *spend.Purse     // the same
	traces *traces.Sender   // the same
	found  *access.Keys
}

// Endpoints overrides the addresses of outside services. Empty fields mean the
// public ones.
type Endpoints struct {
	OSV, ZeroWire, CVE, KEV, EPSS, GitHub, Hub, Clone string
}

// New returns an App connected to the real process.
func New() *App {
	return &App{
		Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr, Getenv: os.Getenv, Runner: execx.System{},
		Journal: journal.Folder(os.Getenv(journalVariable)), Apps: access.Folder(), Tests: trial.File(), UseLogin: true,
		Patience: 5 * time.Second,
	}
}

// Run executes one command line and returns the exit code.
func (a *App) Run(ctx context.Context, args []string) int {
	a.found, a.purse = nil, nil // from an earlier command
	root := &cobra.Command{
		Use:   "mendwire",
		Short: "Find vulnerabilities, leaked secrets and unsafe workflows",
		Long: "Mendwire checks a project or a container filesystem against OSV.dev, vendor advisories\n" +
			"and Cloudflare Zero Wire. From a central repository it also looks for leaked secrets and\n" +
			"unsafe workflows, prepares tested fixes for many projects, and opens pull requests for\n" +
			"people to review.",
		Version:       Version(),
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.SetArgs(append([]string{}, args...)) // with nil, cobra takes the arguments of the program
	root.SetOut(a.Stdout)
	root.SetErr(a.Stderr)
	root.SetVersionTemplate(versionText())
	root.CompletionOptions.HiddenDefaultCmd = true
	root.PersistentPreRunE = func(command *cobra.Command, args []string) error {
		a.writeDown(command, args)
		a.openTraces(command)
		return refuseEmpty(command.Flags())
	}
	addGroup(root, "For one project:", a.checkCommand(), a.triageCommand(), a.fixCommand(), a.mcpCommand())
	addGroup(root, "For many repositories:", a.runCommand(), a.newsCommand(), a.publishCommand(), a.digestCommand(), a.costsCommand(), a.correctionsCommand(), a.memoryCommand())
	root.AddCommand(a.tuiCommand(), a.accessCommand(), a.dashboardCommand(), a.modelsCommand(), a.configCommand(), a.versionCommand(), a.actionCommand(), a.evalCommand())

	code, err := a.exit(root.ExecuteContext(ctx))
	a.closeTraces()
	if err := a.notes.Close(code, err); err != nil {
		fmt.Fprintf(a.Stderr, "mendwire: the journal is not complete: %v\n", err)
	}
	a.notes = nil
	return code
}

// exit prints what went wrong, and returns the exit code and the problem.
func (a *App) exit(err error) (int, error) {
	switch {
	case err == nil:
		return ExitOK, nil
	case errors.Is(err, errFindings):
		return ExitFindings, nil
	case errors.Is(err, errShown):
		return ExitError, err
	default:
		fmt.Fprintf(a.Stderr, "mendwire: %s\n", report.Printable(err.Error()))
		return ExitError, err
	}
}

// refuseEmpty names the flags that were given without a value. A script gives
// one when its variable is not set, and must not think that the flag worked.
func refuseEmpty(flags *pflag.FlagSet) error {
	var problems []error
	flags.Visit(func(flag *pflag.Flag) {
		values := []string{flag.Value.String()}
		if list, ok := flag.Value.(pflag.SliceValue); ok {
			values = list.GetSlice()
		}
		if slices.Contains(values, "") {
			problems = append(problems, fmt.Errorf("--%s is empty", flag.Name))
		}
	})
	return errors.Join(problems...)
}

// addGroup adds commands that the help shows together under a title.
func addGroup(root *cobra.Command, title string, commands ...*cobra.Command) {
	root.AddGroup(&cobra.Group{ID: title, Title: title})
	for _, command := range commands {
		command.GroupID = title
	}
	root.AddCommand(commands...)
}

func (a *App) logger() *slog.Logger {
	return slog.New(slog.NewMultiHandler(a.notes.Handler(), slog.NewTextHandler(a.Stderr, &slog.HandlerOptions{
		ReplaceAttr: func(_ []string, attr slog.Attr) slog.Attr {
			if attr.Key == slog.TimeKey {
				return slog.Attr{} // CI logs already have timestamps
			}
			if kind := attr.Value.Kind(); kind == slog.KindString || kind == slog.KindAny { // such as a name or an error
				attr.Value = slog.StringValue(report.Printable(attr.Value.String()))
			}
			return attr
		},
	})))
}
