package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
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
	"github.com/yezz123/mendwire/internal/report"
	"github.com/yezz123/mendwire/internal/tracker"
	"github.com/yezz123/mendwire/internal/triage"
)

const (
	readTokenVariable  = "MENDWIRE_READ_TOKEN"  //nolint:gosec // the name of a variable
	writeTokenVariable = "MENDWIRE_WRITE_TOKEN" //nolint:gosec // the name of a variable
	// hereVariable is set by GitHub Actions to the repository of the workflow.
	hereVariable = "GITHUB_REPOSITORY"

	defaultResults = "mendwire-results"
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
			"advisories, and the API key of the model for the optional agent, such as\n" +
			agent.KeyVariable + " or LLM_GATEWAY_API_KEY.",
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
		Config: cfg, Engine: a.runEngine(cfg), Tools: a.Runner, Images: registry.NewHub(a.http(), a.Endpoints.Hub),
		Agent:    &agent.Agent{Host: a.host(cfg)},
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
	summarise := func(w io.Writer) error {
		if err := pipeline.Summary(w, cfg, results); err != nil {
			return err
		}
		return inspections(w, cfg, results)
	}
	if summary != "" {
		if err := writeFile(summary, summarise); err != nil {
			return err
		}
	}
	if err := summarise(a.Stdout); err != nil {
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

// inspections adds to the summary of a run how much Gitleaks and zizmor found
// in each repository. The files and lines are in the results of the run, and a
// secret itself is nowhere.
func inspections(w io.Writer, cfg config.Config, results bundle.Bundle) error {
	var out strings.Builder
	for _, repository := range results.Repositories {
		found := repository.Scan
		if len(found.Inspected) == 0 {
			continue
		}
		if out.Len() == 0 {
			fmt.Fprintf(&out, "\n### Secrets and workflows\n\n| Repository | Secrets in the code | Unsafe places in workflows | Of them %s or worse |\n| --- | ---: | ---: | ---: |\n", cfg.Threshold())
		}
		secrets, workflows, failing := "not checked", "not checked", ""
		if slices.Contains(found.Inspected, "gitleaks") {
			secrets = strconv.Itoa(len(found.Secrets))
		}
		if slices.Contains(found.Inspected, "zizmor") {
			workflows, failing = strconv.Itoa(len(found.Workflows)), strconv.Itoa(len(found.FailingWorkflows(cfg.Threshold())))
		}
		fmt.Fprintf(&out, "| %s | %s | %s | %s |\n", report.Escape(repository.Name), secrets, workflows, failing)
	}
	if out.Len() > 0 {
		out.WriteString("\nThe results of the run list the files and lines. They never hold a secret itself.\n")
	}
	_, err := io.WriteString(w, out.String())
	return err
}

func (a *App) publishCommand() *cobra.Command {
	var configPath, input string
	var issue int
	command := &cobra.Command{
		Use:   "publish",
		Short: "Open pull requests and update tracking issues from the results of a run",
		Long: "Publish reads the folder that `mendwire run` wrote. In pull-request mode it opens or\n" +
			"updates one pull request per update, and never merges them. When tracker.repository is\n" +
			"set it also keeps one issue per vulnerability. It runs no project code.\n\n" +
			"Pull requests need a personal access token in " + writeTokenVariable + ". For the issues,\n" +
			"the GITHUB_TOKEN that GitHub gives every workflow is enough.\n\n" +
			"With --issue it only answers that issue, from the results of `mendwire triage --issue`.",
		Args: cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			cfg, err := centralConfig(configPath, nil)
			if err != nil {
				return err
			}
			if issue != 0 {
				return a.reply(command.Context(), cfg, input, issue)
			}
			return a.publish(command.Context(), cfg, input)
		},
	}
	command.Flags().StringVarP(&configPath, "config", "c", "", "configuration file (default: mendwire.yml here)")
	command.Flags().StringVarP(&input, "input", "i", defaultResults, "folder with the results of a run")
	command.Flags().IntVar(&issue, "issue", 0, "only answer this issue in tracker.repository")
	return command
}

// readResults loads the results of a run. They come from a job that handled
// other people's code, so they cannot add repositories.
func readResults(cfg config.Config, input string) (bundle.Bundle, error) {
	results, err := bundle.Read(input)
	if err != nil {
		return results, err
	}
	for _, repository := range results.Repositories {
		if !slices.ContainsFunc(cfg.Repositories, func(r config.Repository) bool { return r.Name == repository.Name }) {
			return results, fmt.Errorf("the results contain %s, which is not in the configuration", repository.Name)
		}
	}
	return results, nil
}

// reply answers the issue in which a person asked the agent to look at
// something. It answers without results too, so that nobody waits in vain.
func (a *App) reply(ctx context.Context, cfg config.Config, input string, issue int) error {
	if cfg.Tracker.Repository == "" {
		return errors.New("--issue needs tracker.repository in the configuration")
	}
	issues, err := a.tracker(cfg)
	if err != nil {
		return err
	}
	request, err := issues.Request(ctx, issue)
	if err != nil {
		return err
	}
	results, err := readResults(cfg, input)
	if err != nil {
		return errors.Join(err, issues.Answer(ctx, request, "I could not look into this. The log of the workflow says why.\n"))
	}
	if err := issues.Reply(ctx, request, results.Repositories); err != nil {
		return err
	}
	_, err = fmt.Fprintf(a.Stdout, "Answered issue %d.\n", issue)
	return err
}

func (a *App) publish(ctx context.Context, cfg config.Config, input string) error {
	results, err := readResults(cfg, input)
	if err != nil {
		return err
	}
	if cfg.Mode == config.ModeReport && cfg.Tracker.Repository == "" {
		_, err := fmt.Fprintln(a.Stdout, "Nothing to publish: report mode is on and no tracker is configured.")
		return err
	}
	var problems []error
	published, err := a.publishUpdates(ctx, cfg, input, results)
	if err != nil {
		problems = append(problems, err) // the issues are still worth updating
	}
	for _, result := range published {
		fmt.Fprintf(a.Stdout, "%s %s: %s\n", result.Repository, result.Package, strings.TrimSpace(strings.Join([]string{string(result.Status), result.URL, result.Reason}, " ")))
		if result.Status == publish.StatusFailed {
			problems = append(problems, fmt.Errorf("%s %s: %s", result.Repository, result.Package, result.Reason))
		}
	}
	if cfg.Tracker.Repository != "" && ctx.Err() == nil {
		if err := a.track(ctx, cfg, results, published); err != nil {
			problems = append(problems, fmt.Errorf("tracker: %w", err))
		}
	}
	return errors.Join(problems...)
}

func (a *App) publishUpdates(ctx context.Context, cfg config.Config, input string, results bundle.Bundle) ([]publish.Result, error) {
	if cfg.Mode != config.ModePullRequest {
		return nil, nil
	}
	token := a.Getenv(writeTokenVariable)
	if token == "" {
		return nil, fmt.Errorf("no pull requests were opened, because %s is not set; docs/setup.md explains how to create it", writeTokenVariable)
	}
	publisher := &publish.Publisher{
		GitHub: github.New(a.http(), a.Endpoints.GitHub, token), Config: cfg, Tools: a.Runner, CloneURL: a.cloneURL, Token: token, Log: a.logger(),
	}
	return publisher.Publish(ctx, input, results)
}

func (a *App) track(ctx context.Context, cfg config.Config, results bundle.Bundle, published []publish.Result) error {
	issues, err := a.tracker(cfg)
	if err != nil {
		return err
	}
	summary, err := issues.Sync(ctx, results, published)
	fmt.Fprintf(a.Stdout, "Tracking issues: %d created, %d updated, %d closed, %d waiting for a later run.\n",
		summary.Created, summary.Updated, summary.Closed, summary.Waiting)
	if summary.OnlyInTools > 0 {
		fmt.Fprintf(a.Stdout, "%d more vulnerabilities get no issue, because only development tools have them.\n", summary.OnlyInTools)
	}
	return err
}

// tracker connects to the issues. GitHub gives every workflow a token for its
// own repository, so only issues in another repository need the personal one.
func (a *App) tracker(cfg config.Config) (*tracker.Tracker, error) {
	token := a.readToken()
	here := a.Getenv(hereVariable)
	if token == "" || here != "" && !strings.EqualFold(here, cfg.Tracker.Repository) {
		token = a.Getenv(writeTokenVariable)
	}
	if token == "" {
		return nil, fmt.Errorf("no token for the issues in %s: set GITHUB_TOKEN in a workflow of that repository, or %s elsewhere", cfg.Tracker.Repository, writeTokenVariable)
	}
	client := github.New(a.http(), a.Endpoints.GitHub, token)
	return &tracker.Tracker{GitHub: client, Config: cfg, Log: a.logger(), Now: time.Now}, nil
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
			issues, err := a.tracker(cfg)
			if err != nil {
				return err
			}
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
