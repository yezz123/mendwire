package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/yezz123/mendwire/internal/agent"
	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/pipeline"
)

// defaultResults is the folder that run and publish use when none is named.
const defaultResults = "mendwire-results"

type runOptions struct {
	configPath string
	only       []string // empty means all
	output     string
	summary    string
	memory     string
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
			cfg, err := centralConfig(options.configPath, options.only)
			if err != nil {
				return err
			}
			if a.Getenv(writeTokenVariable) != "" {
				return fmt.Errorf("%s is set: this command runs project code, so keep the write token in the publish job", writeTokenVariable)
			}
			return a.run(command.Context(), cfg, options)
		},
	}
	flags := command.Flags()
	flags.StringVarP(&options.configPath, "config", "c", "", "configuration file (default: mendwire.yml here)")
	flags.StringVarP(&options.output, "output", "o", defaultResults, "folder for the results")
	flags.StringVar(&options.summary, "summary", "", "also write a Markdown summary to this file")
	flags.StringVar(&options.memory, "memory", "", "file that remembers what the agent answered and which updates it could not solve, so that it does not pay twice")
	flags.StringArrayVar(&options.only, "repository", nil, "only handle this configured repository (repeatable)")
	return command
}

// centralConfig loads a configuration that lists repositories.
func centralConfig(path string, only []string) (config.Config, error) {
	cfg, _, err := loadConfig(path, ".")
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
	if err := os.MkdirAll(options.output, 0o750); err != nil {
		return err
	}
	memory := pipeline.LoadMemory(options.memory)
	runner := a.pipeline(cfg, memory)
	if cfg.Triage.Mode.Asks() {
		triager, err := a.triager(cfg, runner.Engine, memory)
		if err != nil {
			return fmt.Errorf("triage is on but cannot run: %w", err)
		}
		runner.Triager = triager
	}
	if cfg.Mode == config.ModePullRequest && cfg.Agent.Enabled {
		if err := runner.Agent.Ready(); err != nil {
			return fmt.Errorf("the agent is enabled but cannot run: %w", err)
		}
	}
	results, err := runner.Run(ctx, options.output)
	// Also when the run failed or was stopped, because the answers are paid for.
	unsaved := saveMemory(memory, options.memory)
	if err != nil {
		return errors.Join(err, unsaved)
	}
	if options.summary != "" {
		err = writeSummary(options.summary, cfg, results)
	}
	return errors.Join(err, pipeline.Summary(a.Stdout, cfg, results), unsaved, fullyChecked(results))
}

// writeSummary writes as much of the summary as GitHub shows on the page of a run.
func writeSummary(path string, cfg config.Config, results bundle.Bundle) error {
	var text strings.Builder
	if err := pipeline.Summary(&text, cfg, results); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(shorten(text.String())), 0o600)
}

// saveMemory keeps what the agent answered for the next run, if there is a file
// for it. The memory only saves money, so a failure must not cost the results.
func saveMemory(memory *pipeline.Memory, path string) error {
	if path == "" {
		return nil
	}
	if err := memory.Save(path); err != nil {
		return fmt.Errorf("the next run will ask the agent again, because its answers could not be saved: %w", err)
	}
	return nil
}

// fullyChecked fails when a repository, or a part of one, could not be read.
func fullyChecked(results bundle.Bundle) error {
	var failed []string
	for _, repository := range results.Repositories {
		if repository.Error != "" || !repository.Scan.Complete() || len(repository.Weaknesses.Problems) > 0 {
			failed = append(failed, repository.Name)
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("could not fully check: %s", strings.Join(failed, ", "))
	}
	return nil
}
