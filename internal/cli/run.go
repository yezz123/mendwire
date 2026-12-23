package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/yezz123/mendwire/internal/agent"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/pipeline"
	"github.com/yezz123/mendwire/internal/registry"
	"github.com/yezz123/mendwire/internal/scanner"
	"github.com/yezz123/mendwire/internal/triage"
)

// defaultResults is the folder that run and publish use when none is named.
const defaultResults = "mendwire-results"

func (a *App) runCommand() *cobra.Command {
	var configPath, output, summary, memory string
	var only []string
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
			cfg, err := centralConfig(configPath, only)
			if err != nil {
				return err
			}
			if a.Getenv(writeTokenVariable) != "" {
				return fmt.Errorf("%s is set: this command runs project code, so keep the write token in the publish job", writeTokenVariable)
			}
			return a.run(command.Context(), cfg, output, summary, memory)
		},
	}
	flags := command.Flags()
	flags.StringVarP(&configPath, "config", "c", "", "configuration file (default: mendwire.yml here)")
	flags.StringVarP(&output, "output", "o", defaultResults, "folder for the results")
	flags.StringVar(&summary, "summary", "", "also write a Markdown summary to this file")
	flags.StringVar(&memory, "memory", "", "file that remembers what the agent answered and which updates it could not solve, so that it does not pay twice")
	flags.StringArrayVar(&only, "repository", nil, "only handle this configured repository (repeatable)")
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
		cfg.Repositories = slices.DeleteFunc(cfg.Repositories, func(r config.Repository) bool { return !slices.Contains(only, r.Name) })
	}
	if len(cfg.Repositories) == 0 {
		return cfg, errors.New("the configuration lists no repositories")
	}
	return cfg, nil
}

func (a *App) run(ctx context.Context, cfg config.Config, output, summary, memory string) error {
	if err := os.MkdirAll(output, 0o750); err != nil {
		return err
	}
	readToken := a.Getenv(readTokenVariable)
	runner := &pipeline.Pipeline{
		Config: cfg, Engine: a.engine(cfg), Tools: a.Runner, Images: registry.NewHub(a.http(), a.Endpoints.Hub),
		Agent:    &agent.Agent{Host: a.host(cfg)},
		Scanner:  &scanner.Scanner{Tools: a.Runner, Config: cfg.Scanners},
		CloneURL: a.cloneURL, ReadToken: readToken, Log: a.logger(),
		GitHub: github.New(a.http(), a.Endpoints.GitHub, cmp.Or(readToken, a.readToken())),
	}
	var answers triage.Memory // stays nil without a file
	if memory != "" {
		runner.Memory = pipeline.LoadMemory(memory)
		answers = runner.Memory
	}
	if cfg.Triage.Mode.Asks() {
		reader := &agent.Reader{Host: a.host(cfg)}
		if err := reader.Ready(); err != nil {
			return fmt.Errorf("triage is on but cannot run: %w", err)
		}
		runner.Triager = a.triager(cfg, runner.Engine, reader, answers)
	}
	if cfg.Mode == config.ModePullRequest && cfg.Agent.Enabled {
		if err := runner.Agent.Ready(); err != nil {
			return fmt.Errorf("the agent is enabled but cannot run: %w", err)
		}
	}
	results, err := runner.Run(ctx, output)
	if err != nil {
		return err
	}
	if memory != "" {
		if err := runner.Memory.Save(memory); err != nil {
			return err
		}
	}
	if summary != "" {
		if err := writeFile(summary, func(w io.Writer) error { return pipeline.Summary(w, cfg, results) }); err != nil {
			return err
		}
	}
	if err := pipeline.Summary(a.Stdout, cfg, results); err != nil {
		return err
	}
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
