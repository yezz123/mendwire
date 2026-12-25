package cli

import (
	"fmt"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/yezz123/mendwire/internal/traces"
)

// traced lists the commands whose agents a person can look at. An eval is not among
// them, because what it asks has to stay unknown.
var traced = []string{"triage", "run"}

// openTraces lets a command send the steps of its agents, if a person has turned that
// on. Without that, the command works all the same.
func (a *App) openTraces(command *cobra.Command) {
	_, name, _ := strings.Cut(command.CommandPath(), " ")
	if !slices.Contains(traced, name) {
		return
	}
	sender, err := traces.Open(a.Getenv, a.http(), Version())
	if err != nil {
		fmt.Fprintf(a.Stderr, "mendwire: the steps of the agents are not sent: %v\n", err)
	}
	a.traces = sender
	command.SetContext(traces.With(command.Context(), sender))
}

// closeTraces waits a little for what is still on its way, and says what was sent.
func (a *App) closeTraces() {
	said, err := a.traces.Close()
	if said != "" {
		fmt.Fprintf(a.Stderr, "mendwire: %s\n", said)
	}
	if err != nil {
		fmt.Fprintf(a.Stderr, "mendwire: the steps of the agents are not complete: %v\n", err)
	}
	a.traces = nil
}
