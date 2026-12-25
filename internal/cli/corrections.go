package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/report"
	"github.com/yezz123/mendwire/internal/tracker"
	"github.com/yezz123/mendwire/internal/triage"
)

func (a *App) correctionsCommand() *cobra.Command {
	var configPath, output string
	command := &cobra.Command{
		Use:   "corrections",
		Short: "List what people wrote about wrong answers of the agent",
		Long: "A person corrects an answer with a comment under its issue. The first line is\n" +
			"\"/correct affected\" or \"/correct not affected\", and the reason comes below. It counts\n" +
			fmt.Sprintf("for %d days when its author may change the repository with the issues. To take one\n", tracker.CorrectionDays) +
			"back, delete the comment.\n\n" +
			"With --output, it also writes those that count to a file for `mendwire run --corrections`.\n" +
			"Run executes code of the projects, so its job cannot read issues. This command only reads\n" +
			"issues, and needs a job of its own.",
		Example: "  mendwire corrections\n  mendwire corrections --output corrections.json",
		Args:    cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			cfg, err := centralConfig(configPath, nil)
			if err != nil {
				return err
			}
			return a.corrections(command.Context(), cfg, output)
		},
	}
	command.Flags().StringVarP(&configPath, "config", "c", "", "configuration file (default: mendwire.yml here)")
	command.Flags().StringVarP(&output, "output", "o", "", "also write those that count to this file")
	return command
}

func (a *App) corrections(ctx context.Context, cfg config.Config, output string) error {
	if output != "" && (cfg.Tracker.Repository == "" || !cfg.Triage.Mode.Shows()) {
		// The workflow of everybody has this step, also before there are answers to correct.
		if err := (triage.Corrections{Known: []triage.Correction{}}).Save(output); err != nil {
			return err
		}
		_, err := fmt.Fprintln(a.Stdout, "There is nothing to correct: that needs tracker.repository, and triage.mode suggest or lead.")
		return err
	}
	issues, err := a.tracker(ctx, cfg)
	if err != nil {
		return err
	}
	all, unread := issues.Corrections(ctx)
	if output != "" { // also when something is missing, because the file says so
		unread = errors.Join(unread, tracker.Counting(all, unread).Save(output))
	}
	return errors.Join(writeCorrections(a.Stdout, all), unread)
}

func writeCorrections(w io.Writer, all []tracker.Correction) error {
	var counting, others strings.Builder
	count := 0
	for _, c := range all {
		if c.Problem != "" {
			fmt.Fprintf(&others, "%s\n  by %s: %s\n", report.Plain(c.Link), report.Plain(c.By), report.Plain(c.Problem))
			continue
		}
		count++
		fmt.Fprintf(&counting, "%s in %s: %s\n  %s\n  by %s on %s, counts until %s\n", report.Plain(c.Vulnerability), report.Plain(c.Repository), c.Verdict,
			report.Plain(c.Reason), report.Plain(c.By), c.Written.Format(time.DateOnly), c.Written.AddDate(0, 0, tracker.CorrectionDays).Format(time.DateOnly))
		if c.Said != "" {
			fmt.Fprintf(&counting, "  The agent had said: %s. %s\n", c.Said, report.Plain(c.Because))
		}
		fmt.Fprintf(&counting, "  %s\n\n", report.Plain(c.Link))
	}
	text := counting.String()
	if count == 0 {
		text = "Nobody has corrected an answer.\n"
	}
	if others.Len() > 0 {
		text = strings.TrimRight(text, "\n") + "\n\nThese do not count:\n\n" + others.String()
	}
	_, err := io.WriteString(w, text)
	return err
}
