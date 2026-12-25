package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/yezz123/mendwire/internal/agent"
	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/pipeline"
	"github.com/yezz123/mendwire/internal/steer"
	"github.com/yezz123/mendwire/internal/triage"
)

// defaultResults is the folder that run and publish use when none is named.
const defaultResults = "mendwire-results"

type runOptions struct {
	configPath string
	only       []string // empty means all
	output     string
	summary    string
	memory     string
	packages   string
	approved   []string // jobs of agents that need no yes any more
	// corrections is the file of `mendwire corrections`.
	corrections string
	allowance   string
}

func (a *App) runCommand() *cobra.Command {
	var options runOptions
	command := &cobra.Command{
		Use:   "run",
		Short: "Check every configured repository and prepare updates, without writing to GitHub",
		Long: "Run clones the repositories in mendwire.yml, checks them, and in pull-request mode\n" +
			"prepares and tests updates. It saves the results in a folder for `mendwire publish`.\n\n" +
			"Run executes the projects' own tests, so never give it a token that can write.\n" +
			"It reads " + readTokenVariable + " to clone private repositories, GITHUB_TOKEN to read public\n" +
			"advisories, and the API key of the model for the optional agent, such as\n" +
			agent.KeyVariable + " or LLM_GATEWAY_API_KEY. On your own computer, models from\n" +
			"Anthropic can use the login of the claude command instead.",
		Args: cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			for _, approval := range options.approved {
				if err := steer.CheckApproval(approval); err != nil {
					return fmt.Errorf("--approve: %w", err)
				}
			}
			var only []string
			for _, names := range options.only { // `mendwire news` puts commas between them
				only = append(only, strings.Split(names, ",")...)
			}
			cfg, err := centralConfig(options.configPath, only)
			if err != nil {
				return err
			}
			if a.Getenv(writeTokenVariable) != "" {
				return fmt.Errorf("%s is set: this command runs project code, so keep the write token in the publish job", writeTokenVariable)
			}
			if err := a.refuseDatabase(); err != nil {
				return err
			}
			return a.run(command.Context(), cfg, options)
		},
	}
	flags := command.Flags()
	flags.StringVarP(&options.configPath, "config", "c", "", "configuration file (default: mendwire.yml here)")
	flags.StringVarP(&options.output, "output", "o", defaultResults, "folder for the results")
	flags.StringVar(&options.summary, "summary", "", "also write a Markdown summary to this file")
	flags.StringVar(&options.memory, "memory", "", "file that remembers what the agent answered and which updates it could not solve, so that it does not pay twice, which commits Gitleaks has read, and the work of a run that was stopped")
	flags.StringVar(&options.corrections, "corrections", "", "file of mendwire corrections, with what people wrote about wrong answers of the agent")
	flags.StringVar(&options.packages, "packages", "", "file for the packages of each repository, so that `mendwire news` can compare them later")
	flags.StringVar(&options.allowance, "allowance", "", allowanceHelp)
	flags.StringArrayVar(&options.only, "repository", nil, "only handle this configured repository (repeatable, or several with commas)")
	flags.StringSliceVar(&options.approved, "approve", nil, "allow a job that waits for a yes because of ask_first, such as repair, repair:acme/shop, repair:acme/shop:next or all (repeatable)")
	return command
}

// centralConfig loads a configuration that lists repositories.
func centralConfig(path string, only []string) (config.Config, error) {
	cfg, _, err := ownConfig(path)
	if err != nil {
		return cfg, err
	}
	for _, name := range only {
		if _, known := cfg.Repository(name); !known {
			return cfg, fmt.Errorf("%s is not in the configuration", name)
		}
	}
	if len(only) > 0 {
		cfg.Repositories = slices.DeleteFunc(cfg.Repositories, func(r config.Repository) bool {
			return !slices.ContainsFunc(only, func(name string) bool { return strings.EqualFold(name, r.Name) })
		})
	}
	if len(cfg.Repositories) == 0 {
		return cfg, errors.New("the configuration lists no repositories")
	}
	return cfg, nil
}

func (a *App) run(ctx context.Context, cfg config.Config, options runOptions) error {
	allowance, err := a.openPurse(cfg, options.allowance)
	if err != nil {
		return err
	}
	if err := bundle.Prepare(options.output); err != nil {
		return err
	}
	if a.Steer == nil { // nobody watches, but the rules count
		a.Steer = steer.New(false)
	}
	a.Steer.AskFirst(steer.Rules{Kinds: cfg.AskFirst.Jobs, AboveUSD: cfg.AskFirst.AboveUSD, Wait: cfg.AskFirst.Wait, Approved: options.approved})
	started := time.Now().UTC()
	results, err := a.checkAll(ctx, cfg, options)
	err = errors.Join(err, a.savePackages(options, results))
	if len(results.Repositories) == 0 { // it could not even start
		return errors.Join(err, saveNothing(options.output, bundle.Bundle{StartedAt: started}, allowance))
	}
	notes := a.moneyNotes(cfg)
	if options.summary != "" {
		err = errors.Join(err, writeSummary(options.summary, cfg, results, notes))
	}
	return errors.Join(err, pipeline.Summary(a.Stdout, cfg, results, notes...), fullyChecked(results))
}

// checkAll checks the repositories and saves the results.
func (a *App) checkAll(ctx context.Context, cfg config.Config, options runOptions) (bundle.Bundle, error) {
	memory := pipeline.LoadMemory(options.memory)
	runner := a.pipeline(cfg, memory)
	if cfg.Triage.Mode.Asks() {
		triager, err := a.triager(cfg, runner.Engine, memory)
		if err != nil {
			return bundle.Bundle{}, fmt.Errorf("triage is on but cannot run: %w", err)
		}
		runner.Triager, runner.Judge = triager, a.judge(cfg, triager, memory)
		if cfg.Plan.Enabled { // when it cannot work, the usual order counts
			runner.Planner = &agent.Planner{Host: a.host(cfg)}
			if cfg.Plan.Model != "" { // the others are the models of triage
				a.warnUntested(cfg, forPlan(cfg))
			}
		}
		if cfg.AccessChecks.Enabled {
			budget, err := a.budget(cfg.AccessChecks.MaxBudgetUSD, cfg.Triage.MaxQuestionUSD)
			if err != nil {
				return bundle.Bundle{}, fmt.Errorf("access_checks is on but cannot run: %w", err)
			}
			runner.Explorer = a.explorer(cfg, budget)
			runner.Explorer.Memory, runner.Explorer.Judge.Memory = memory, memory
		}
		switch {
		case options.corrections != "": // before any code of a project runs, which could change the file
			runner.Corrections = triage.LoadCorrections(options.corrections)
		case cfg.Tracker.Repository != "" && cfg.Triage.Mode.Shows():
			a.logger().Warn("the agent does not know what people corrected in the issues: `mendwire corrections --output FILE` reads it in a job of its own, and --corrections FILE hands it over")
		}
		if problem := runner.Corrections.Problem; problem != "" {
			a.logger().Warn(problem)
		}
	}
	if cfg.Mode == config.ModePullRequest && cfg.Agent.Enabled {
		if err := runner.Agent.Ready(); err != nil {
			return bundle.Bundle{}, fmt.Errorf("the agent is enabled but cannot run: %w", err)
		}
		a.warnUntested(cfg, forRepairs(cfg))
	}
	return runner.Run(ctx, options.output)
}

// writeSummary writes as much of the summary as GitHub shows on the page of a run.
func writeSummary(path string, cfg config.Config, results bundle.Bundle, notes []string) error {
	var text strings.Builder
	if err := pipeline.Summary(&text, cfg, results, notes...); err != nil {
		return err
	}
	return writeText(path, text.String())
}

// writeText writes as much of a text as GitHub shows on the page of a run.
func writeText(path, text string) error { return os.WriteFile(path, []byte(shorten(text)), 0o600) }

// fullyChecked fails when a repository, or a part of one, could not be read.
func fullyChecked(results bundle.Bundle) error {
	var failed []string
	for _, repository := range results.Repositories {
		if !repository.Complete() || len(repository.Weaknesses.Problems) > 0 {
			failed = append(failed, repository.Name)
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("could not fully check: %s", strings.Join(failed, ", "))
	}
	return nil
}
