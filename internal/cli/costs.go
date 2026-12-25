package cli

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/eval"
	"github.com/yezz123/mendwire/internal/spend"
)

// The limit for a month needs three jobs. The first one can write to the issues,
// and sets money aside. The second one asks a model, and cannot see what others
// have spent. The third one can write again, and says what it really cost.

const allowanceHelp = "what this command may spend of limits.monthly_usd, as printed by mendwire costs reserve; without it and with that limit, no agent starts"

// tryVariable counts the tries of a workflow. GitHub sets it.
const tryVariable = "GITHUB_RUN_ATTEMPT"

func (a *App) costsCommand() *cobra.Command {
	var configPath string
	command := &cobra.Command{
		Use:   "costs",
		Short: "Show what the agent cost, by repository, job and model",
		Long: "Costs prints what the runs of this month and the last one cost, for which repository, job\n" +
			"and model, the most expensive jobs, and what the money brought. It reads the issue in\n" +
			"tracker.repository that `mendwire publish` keeps up to date.\n\n" +
			"With limits.monthly_usd in the configuration, `mendwire costs reserve` sets a part of the\n" +
			"month's money aside before a command that asks a model.\n\n" +
			"In a workflow of tracker.repository, GITHUB_TOKEN is enough. Elsewhere it needs\n" +
			writeTokenVariable + ".",
		Args: cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			cfg, _, err := ownConfig(configPath)
			if err != nil {
				return err
			}
			issues, err := a.tracker(command.Context(), cfg)
			if err != nil {
				return err
			}
			text, err := issues.Costs(command.Context())
			if err != nil {
				return err
			}
			_, err = fmt.Fprint(a.Stdout, text)
			return err
		},
	}
	command.Flags().StringVarP(&configPath, "config", "c", "", "configuration file (default: mendwire.yml here)")
	command.AddCommand(a.costsReserveCommand(), a.costsSettleCommand())
	return command
}

// purposes are the commands that can set money aside, as --for names them.
var purposes = []string{"run", "issue", "eval-weekly", "eval-monthly", "eval-change"}

func (a *App) costsReserveCommand() *cobra.Command {
	var configPath, purpose string
	command := &cobra.Command{
		Use:   "reserve",
		Short: "Set aside what a command may spend this month, and print it for --allowance",
		Long: "Reserve sets a part of limits.monthly_usd aside, so that two runs at the same time cannot\n" +
			"spend it twice. It prints a text for the option --allowance of `mendwire run`, `mendwire\n" +
			"triage --issue`, `mendwire eval` and of the command that publishes their results. That one\n" +
			"gives back what was not spent. Until then, all of it counts as spent.\n\n" +
			"Without limits.monthly_usd it changes nothing, and what it prints allows everything.",
		Example: "  allowance=$(mendwire costs reserve --for run)\n" +
			"  mendwire run --allowance \"$allowance\"\n" +
			"  mendwire publish --allowance \"$allowance\"",
		Args: cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			cfg, _, err := ownConfig(configPath)
			if err != nil {
				return err
			}
			need, err := needOf(cfg, purpose)
			if err != nil {
				return err
			}
			if cfg.Limits.MonthlyUSD == nil { // a tracker is not needed for this
				_, err := fmt.Fprintln(a.Stdout, spend.Allowance{Unlimited: true})
				return err
			}
			issues, err := a.tracker(command.Context(), cfg)
			if err != nil {
				return err
			}
			allowance, err := issues.Reserve(command.Context(), "mendwire "+purpose, need)
			if err != nil {
				return err
			}
			allowance.Try = a.try()
			fmt.Fprintf(a.Stderr, "$%.2f of this month's $%.2f were spent or set aside. This command may spend $%.2f.\n",
				allowance.Spent, *cfg.Limits.MonthlyUSD, allowance.USD)
			_, err = fmt.Fprintln(a.Stdout, allowance)
			return err
		},
	}
	command.Flags().StringVarP(&configPath, "config", "c", "", "configuration file (default: mendwire.yml here)")
	command.Flags().StringVar(&purpose, "for", "", "what the money is for: "+strings.Join(purposes, ", "))
	_ = command.MarkFlagRequired("for")
	return command
}

func (a *App) costsSettleCommand() *cobra.Command {
	var configPath string
	command := &cobra.Command{
		Use:   "settle ID DOLLARS",
		Short: "Say what a run cost that never said it itself",
		Long: "Settle corrects what a run cost. A run that was stopped early leaves the money that was set\n" +
			"aside for it, and all of that counts as spent. `mendwire costs` shows the ID. Your provider\n" +
			"knows what the run really cost.",
		Example: "  mendwire costs settle 4kq0zt7m2x 1.20",
		Args:    cobra.ExactArgs(2),
		RunE: func(command *cobra.Command, args []string) error {
			usd, err := strconv.ParseFloat(strings.TrimPrefix(args[1], "$"), 64)
			if err != nil || !spend.Amount(usd) {
				return fmt.Errorf("%q is no amount of dollars, such as 1.20", args[1])
			}
			if !spend.ValidID(args[0]) {
				return fmt.Errorf("%q is not the ID of a run: `mendwire costs` shows them", args[0])
			}
			cfg, _, err := ownConfig(configPath)
			if err != nil {
				return err
			}
			issues, err := a.tracker(command.Context(), cfg)
			if err != nil {
				return err
			}
			if err := issues.CorrectCost(command.Context(), args[0], usd); err != nil {
				return err
			}
			_, err = fmt.Fprintf(a.Stdout, "The run %s counts as $%.2f now.\n", args[0], usd)
			return err
		},
	}
	command.Flags().StringVarP(&configPath, "config", "c", "", "configuration file (default: mendwire.yml here)")
	return command
}

// needOf returns what a command would like to spend.
func needOf(cfg config.Config, purpose string) (spend.Need, error) {
	if kind, ok := strings.CutPrefix(purpose, "eval-"); ok && slices.Contains(purposes, purpose) {
		most, err := eval.MaxCost(cfg, eval.Kind(kind))
		return spend.Need{Most: most, One: most, Whole: true}, err
	}
	switch purpose {
	case "issue":
		return spend.Need{Most: cfg.Triage.MaxBudgetUSD, One: cfg.Triage.MaxQuestionUSD, Person: true}, nil
	case "run":
		var need spend.Need
		if cfg.Triage.Mode.Asks() {
			need.Most, need.One = cfg.Triage.MaxBudgetUSD, cfg.Triage.MaxQuestionUSD
			if cfg.AccessChecks.Enabled {
				need.Most += cfg.AccessChecks.MaxBudgetUSD
			}
		}
		if cfg.Mode == config.ModePullRequest && cfg.Agent.Enabled {
			need.Most += float64(len(cfg.Repositories)*cfg.Limits.AgentRuns) * cfg.Agent.MaxBudgetUSD
			need.One = max(need.One, cfg.Agent.MaxBudgetUSD)
		}
		return need, nil
	}
	return spend.Need{}, fmt.Errorf("--for must be one of: %s", strings.Join(purposes, ", "))
}

// try returns which try of a workflow this is, or 0 outside of one.
func (a *App) try() int {
	try, err := strconv.Atoi(a.Getenv(tryVariable))
	if err != nil {
		return 0
	}
	return try
}

// allowed returns what a command that asks a model may spend. Without the text of
// an allowance and with a limit for the month, that is nothing. The ID is that of the
// text also when the limit is gone by now, because somebody has to settle it.
func (a *App) allowed(cfg config.Config, text string) (spend.Allowance, error) {
	allowance := spend.Allowance{Missing: true}
	if text != "" {
		var err error
		if allowance, err = spend.ParseAllowance(text); err != nil {
			return allowance, err
		}
	}
	switch {
	case cfg.Limits.MonthlyUSD == nil:
		return spend.Allowance{ID: allowance.ID, Unlimited: true}, nil
	case allowance.Unlimited: // from before there was a limit
		return spend.Allowance{Missing: true}, nil
	}
	return allowance.In(a.try()), nil
}

// openPurse gets the money for a command that asks a model.
func (a *App) openPurse(cfg config.Config, text string) (spend.Allowance, error) {
	allowance, err := a.allowed(cfg, text)
	a.purse = spend.NewPurse(allowance)
	return allowance, err
}

// idOf returns the ID in an allowance. Everything else in it is only for the
// command that spends the money.
func idOf(text string) (string, error) {
	if text == "" {
		return "", nil
	}
	allowance, err := spend.ParseAllowance(text)
	return allowance.ID, err
}

// moneyNotes says what the limit for the month changed about this command.
func (a *App) moneyNotes(cfg config.Config) []string {
	if cfg.Limits.MonthlyUSD == nil {
		return nil
	}
	return a.purse.Notes(*cfg.Limits.MonthlyUSD)
}

// saveNothing writes empty results when a command could not even start, so that the
// next job gives back what was set aside for it.
func saveNothing(output string, results bundle.Bundle, allowance spend.Allowance) error {
	if allowance.ID == "" {
		return nil
	}
	results.FinishedAt = time.Now().UTC()
	return bundle.Write(output, results)
}
