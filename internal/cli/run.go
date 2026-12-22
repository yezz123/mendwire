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
	"time"

	"github.com/spf13/cobra"

	"github.com/yezz123/mendwire/internal/agent"
	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/pipeline"
	"github.com/yezz123/mendwire/internal/publish"
	"github.com/yezz123/mendwire/internal/registry"
	"github.com/yezz123/mendwire/internal/tracker"
)

const (
	readTokenVariable  = "MENDWIRE_READ_TOKEN"  //nolint:gosec // the name of a variable
	writeTokenVariable = "MENDWIRE_WRITE_TOKEN" //nolint:gosec // the name of a variable
)

func (a *App) cloneURL(name string) string {
	base := a.Endpoints.Clone
	if base == "" {
		base = "https://github.com/"
	}
	return base + name + ".git"
}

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
			"advisories, and " + agent.KeyVariable + " for the optional agent.",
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
	flags.StringVarP(&output, "output", "o", "mendwire-results", "folder for the results")
	flags.StringVar(&summary, "summary", "", "also write a Markdown summary to this file")
	flags.StringVar(&memory, "memory", "", "file that remembers which updates the agent could not solve, so that it waits a week before trying again")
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
		if !slices.ContainsFunc(cfg.Repositories, func(r config.Repository) bool { return r.Name == name }) {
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
		Agent:    &agent.Agent{Runner: a.Runner, Config: cfg.Agent, Key: a.Getenv(agent.KeyVariable)},
		CloneURL: a.cloneURL, ReadToken: readToken, Log: a.logger(),
		GitHub: github.New(a.http(), a.Endpoints.GitHub, cmp.Or(readToken, a.readToken())),
	}
	if memory != "" {
		runner.Memory = pipeline.LoadMemory(memory)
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
		if repository.Error != "" || !repository.Scan.Complete() {
			failed = append(failed, repository.Name)
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("could not fully check: %s", strings.Join(failed, ", "))
	}
	return nil
}

func (a *App) publishCommand() *cobra.Command {
	var configPath, input string
	command := &cobra.Command{
		Use:   "publish",
		Short: "Open pull requests and update tracking issues from the results of a run",
		Long: "Publish reads the folder that `mendwire run` wrote. In pull-request mode it opens or\n" +
			"updates one pull request per update, and never merges them. When tracker.repository is\n" +
			"set it also keeps one issue per vulnerability. It runs no project code.\n\n" +
			"It needs a token in " + writeTokenVariable + ".",
		Args: cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			cfg, err := centralConfig(configPath, nil)
			if err != nil {
				return err
			}
			return a.publish(command.Context(), cfg, input)
		},
	}
	command.Flags().StringVarP(&configPath, "config", "c", "", "configuration file (default: mendwire.yml here)")
	command.Flags().StringVarP(&input, "input", "i", "mendwire-results", "folder with the results of a run")
	return command
}

func (a *App) publish(ctx context.Context, cfg config.Config, input string) error {
	results, err := bundle.Read(input)
	if err != nil {
		return err
	}
	if cfg.Mode == config.ModeReport && cfg.Tracker.Repository == "" {
		_, err := fmt.Fprintln(a.Stdout, "Nothing to publish: report mode is on and no tracker is configured.")
		return err
	}
	client, err := a.writeClient()
	if err != nil {
		return err
	}
	publisher := &publish.Publisher{
		GitHub: client, Config: cfg, Tools: a.Runner, CloneURL: a.cloneURL, Token: a.Getenv(writeTokenVariable), Log: a.logger(),
	}
	published, err := publisher.Publish(ctx, input, results)
	if err != nil {
		return err
	}
	var problems []error
	for _, result := range published {
		fmt.Fprintf(a.Stdout, "%s %s: %s\n", result.Repository, result.Package, strings.TrimSpace(strings.Join([]string{string(result.Status), result.URL, result.Reason}, " ")))
		if result.Status == publish.StatusFailed {
			problems = append(problems, fmt.Errorf("%s %s: %s", result.Repository, result.Package, result.Reason))
		}
	}
	if cfg.Tracker.Repository != "" {
		summary, err := a.tracker(client, cfg).Sync(ctx, results, published)
		if err != nil {
			problems = append(problems, fmt.Errorf("tracker: %w", err))
		}
		fmt.Fprintf(a.Stdout, "Tracking issues: %d created, %d updated, %d closed, %d waiting for a later run.\n",
			summary.Created, summary.Updated, summary.Closed, summary.Waiting)
	}
	return errors.Join(problems...)
}

func (a *App) writeClient() (*github.Client, error) {
	token := a.Getenv(writeTokenVariable)
	if token == "" {
		return nil, fmt.Errorf("%s is not set", writeTokenVariable)
	}
	return github.New(a.http(), a.Endpoints.GitHub, token), nil
}

func (a *App) tracker(client *github.Client, cfg config.Config) *tracker.Tracker {
	return &tracker.Tracker{GitHub: client, Config: cfg, Log: a.logger(), Now: time.Now}
}

func (a *App) digestCommand() *cobra.Command {
	var configPath string
	var post bool
	command := &cobra.Command{
		Use:   "digest",
		Short: "Summarise the past week from the tracking issues",
		Args:  cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			cfg, _, err := loadConfig(configPath, ".")
			if err != nil {
				return err
			}
			if cfg.Tracker.Repository == "" {
				return errors.New("the digest needs tracker.repository in the configuration")
			}
			client, err := a.writeClient()
			if err != nil {
				return err
			}
			issues := a.tracker(client, cfg)
			title, text, err := issues.Digest(command.Context())
			if err != nil {
				return err
			}
			if !post {
				_, err = fmt.Fprintf(a.Stdout, "# %s\n\n%s", title, text)
				return err
			}
			url, err := issues.Post(command.Context(), title, text)
			if err == nil {
				_, err = fmt.Fprintln(a.Stdout, url)
			}
			return err
		},
	}
	command.Flags().StringVarP(&configPath, "config", "c", "", "configuration file (default: mendwire.yml here)")
	command.Flags().BoolVar(&post, "post", false, "post the summary as an issue instead of printing it")
	return command
}
