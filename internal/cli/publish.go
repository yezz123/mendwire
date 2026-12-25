package cli

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/spf13/cobra"

	"github.com/yezz123/mendwire/internal/access"
	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/journal"
	"github.com/yezz123/mendwire/internal/memory"
	"github.com/yezz123/mendwire/internal/parallel"
	"github.com/yezz123/mendwire/internal/publish"
	"github.com/yezz123/mendwire/internal/report"
	"github.com/yezz123/mendwire/internal/triage"
)

func (a *App) publishCommand() *cobra.Command {
	var configPath, input, folder, allowance string
	var issue int
	command := &cobra.Command{
		Use:   "publish",
		Short: "Open pull requests and update tracking issues from the results of a run",
		Long: "Publish reads the folder that `mendwire run` wrote. In pull-request mode it opens or\n" +
			"updates one pull request per update, and never merges them. When tracker.repository is\n" +
			"set it also keeps one issue per vulnerability. It runs no project code.\n\n" +
			"Pull requests need a personal access token in " + writeTokenVariable + ". For the issues,\n" +
			"the GITHUB_TOKEN that GitHub gives every workflow is enough. On your own computer, the\n" +
			"GitHub App of `mendwire access create-app` or the login of gh works as well.\n\n" +
			"With --issue it only answers that issue, from the results of `mendwire triage --issue`.\n" +
			"With --memory it also writes down which of its pull requests people closed without\n" +
			"merging, and why, for `mendwire memory push`.",
		Args: cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			cfg, err := centralConfig(configPath, nil)
			if err != nil {
				return err
			}
			setAside, err := idOf(allowance)
			if err != nil {
				return err
			}
			if issue != 0 {
				return a.reply(command.Context(), cfg, input, setAside, issue)
			}
			return a.publish(command.Context(), cfg, input, setAside, folder)
		},
	}
	command.Flags().StringVarP(&configPath, "config", "c", "", "configuration file (default: mendwire.yml here)")
	command.Flags().StringVarP(&input, "input", "i", defaultResults, "folder with the results of a run")
	command.Flags().Var((*issueNumber)(&issue), "issue", "only answer this issue in tracker.repository")
	command.Flags().StringVar(&folder, "memory", "", "also write what people decided about pull requests to this folder")
	command.Flags().StringVar(&allowance, "allowance", "", "the text that the run got from mendwire costs reserve, to give back what it did not spend")
	command.MarkFlagsMutuallyExclusive("issue", "memory")
	return command
}

// maxAge is how old the results of a run can be. GitHub can repeat the job that
// publishes them for 30 days. By then a newer run knows more, and an issue only
// tells that when the run has changed it. The runs of the example are at least
// nine hours apart.
const maxAge = 8 * time.Hour

// readResults loads the results of a run. They come from a job that handled
// other people's code, so they cannot add repositories. They cannot begin in the
// future either, or they would count as the newest ones until then. What they say
// about regions has to hold here too.
func readResults(cfg config.Config, input string) (bundle.Bundle, error) {
	results, err := bundle.Read(input)
	if err != nil {
		return results, err
	}
	for _, repository := range results.Repositories {
		configured, known := cfg.Repository(repository.Name)
		if !known {
			return results, notConfigured(repository.Name)
		}
		regions := triage.RegionsOf(cfg, configured)
		for i := range repository.Triage.Answers {
			answer := &repository.Triage.Answers[i]
			answer.Exposure = answer.CheckedExposure(regions)
		}
	}
	for _, job := range results.Jobs {
		if _, known := cfg.Repository(job.Repository); !known {
			return results, notConfigured(job.Repository)
		}
	}
	if now := time.Now().UTC(); results.StartedAt.After(now) {
		results.StartedAt = now
	}
	return results, nil
}

func notConfigured(name string) error {
	return fmt.Errorf("the results contain %s, which is not in the configuration", name)
}

func (a *App) publish(ctx context.Context, cfg config.Config, input, setAside, folder string) error {
	if folder != "" { // the next job takes it, whatever happens here
		if err := os.MkdirAll(folder, 0o700); err != nil {
			a.logger().Warn("there is no place for what people decided", "error", err)
			folder = ""
		}
	}
	results, err := readResults(cfg, input)
	if err != nil {
		return err
	}
	if results.Issue != 0 {
		return fmt.Errorf("the results in %s are only about issue %d: add --issue %d", input, results.Issue, results.Issue)
	}
	if age := time.Since(results.FinishedAt); age > maxAge {
		return fmt.Errorf("the results in %s are %d hours old, and a newer run may know more: start a new one", input, int(age.Hours()))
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
	repaired, err := a.repairWorkflows(ctx, cfg, results)
	if err != nil {
		problems = append(problems, err)
	}
	replaced, err := a.replaceSecrets(ctx, cfg, results)
	if err != nil {
		problems = append(problems, err)
	}
	corrected, err := a.repairCode(ctx, cfg, input, results)
	if err != nil {
		problems = append(problems, err)
	}
	published = slices.Concat(published, repaired, replaced, corrected)
	for _, result := range published {
		a.notes.Pull(journal.Pull{
			Repository: result.Repository, Package: result.Package, Status: string(result.Status),
			URL: result.URL, Reason: result.Reason, ChecksFail: result.ChecksFail,
		})
		fmt.Fprintln(a.Stdout, report.Plain(fmt.Sprintf("%s %s: %s %s %s", result.Repository, result.Package, result.Status, result.URL, result.Reason)))
		if result.Status == publish.StatusFailed {
			problems = append(problems, fmt.Errorf("%s %s: %s", result.Repository, result.Package, result.Reason))
		}
	}
	if cfg.Tracker.Repository != "" {
		if err := a.track(ctx, cfg, results, setAside, published); err != nil {
			problems = append(problems, fmt.Errorf("tracker: %w", err))
		}
	}
	if folder != "" && cfg.Mode == config.ModePullRequest {
		a.writeDecisions(ctx, cfg, folder, decisionTime)
	}
	if len(problems) > 0 { // the agent's work in them was paid for
		problems = append(problems, fmt.Errorf("the same results can be published again within %d hours after the run", int(maxAge.Hours())))
	}
	return errors.Join(problems...)
}

func (a *App) publishUpdates(ctx context.Context, cfg config.Config, input string, results bundle.Bundle) ([]publish.Result, error) {
	if cfg.Mode != config.ModePullRequest {
		return nil, nil
	}
	return a.eachOwner(ctx, cfg, results, "Pull requests", a.keys().Write, func(publisher *publish.Publisher, some bundle.Bundle) ([]publish.Result, error) {
		return publisher.Publish(ctx, input, some)
	})
}

// repairWorkflows opens the pull requests with changed workflows. They need a key
// that may do this, and nothing else gets that key.
func (a *App) repairWorkflows(ctx context.Context, cfg config.Config, results bundle.Bundle) ([]publish.Result, error) {
	if !cfg.RepairsWorkflows() {
		return nil, nil
	}
	results.Repositories = slices.DeleteFunc(slices.Clone(results.Repositories), func(r bundle.Repository) bool { return len(r.Workflows.Changes) == 0 })
	return a.eachOwner(ctx, cfg, results, "Repairs of workflows", a.keys().Workflows, func(publisher *publish.Publisher, some bundle.Bundle) ([]publish.Result, error) {
		return publisher.Repair(ctx, some)
	})
}

// replaceSecrets opens the pull requests about revoked secrets.
func (a *App) replaceSecrets(ctx context.Context, cfg config.Config, results bundle.Bundle) ([]publish.Result, error) {
	if cfg.Mode != config.ModePullRequest {
		return nil, nil
	}
	results.Repositories = slices.DeleteFunc(slices.Clone(results.Repositories), func(r bundle.Repository) bool { return len(r.Secrets.Changes) == 0 })
	return a.eachOwner(ctx, cfg, results, "Pull requests about secrets", a.keys().Write, func(publisher *publish.Publisher, some bundle.Bundle) ([]publish.Result, error) {
		return publisher.ReplaceSecrets(ctx, some)
	})
}

// repairCode opens the pull requests that repair mistakes in the projects' own code.
func (a *App) repairCode(ctx context.Context, cfg config.Config, input string, results bundle.Bundle) ([]publish.Result, error) {
	if !cfg.RepairsCode() {
		return nil, nil
	}
	results.Repositories = slices.DeleteFunc(slices.Clone(results.Repositories), func(r bundle.Repository) bool { return len(r.CodeRepairs) == 0 })
	return a.eachOwner(ctx, cfg, results, "Repairs of code", a.keys().Write, func(publisher *publish.Publisher, some bundle.Bundle) ([]publish.Result, error) {
		return publisher.RepairCode(ctx, input, some)
	})
}

// eachOwner publishes the results of each owner with the key for them, such as a
// GitHub App. What names the pull requests for people.
func (a *App) eachOwner(ctx context.Context, cfg config.Config, results bundle.Bundle, what string,
	find func(context.Context, string) (access.Key, error), run func(*publish.Publisher, bundle.Bundle) ([]publish.Result, error),
) ([]publish.Result, error) {
	owners := map[string][]bundle.Repository{}
	for _, repository := range results.Repositories {
		owner, _, _ := strings.Cut(repository.Name, "/")
		owners[owner] = append(owners[owner], repository)
	}
	none := "no " + strings.ToLower(what[:1]) + what[1:]
	var published []publish.Result
	var problems []error
	var closed []string
	for _, owner := range slices.Sorted(maps.Keys(owners)) {
		key, err := find(ctx, owner)
		switch {
		case err != nil:
			problems = append(problems, fmt.Errorf("%s were opened for %s: %w", none, owner, err))
			continue
		case key.Token == "":
			closed = append(closed, owner)
			continue
		case key.From != writeTokenVariable: // nobody has named it, so say what it is
			fmt.Fprintf(a.Stdout, "%s for %s come from %s.\n", what, owner, key.From)
		}
		publisher := &publish.Publisher{
			GitHub: a.github(key.Token), Config: cfg, Runner: a.Runner, CloneURL: a.cloneURL, Token: key.Token, Log: a.logger(),
		}
		some := results
		some.Repositories = owners[owner]
		made, err := run(publisher, some)
		published = append(published, made...)
		problems = append(problems, err)
	}
	if len(closed) > 0 {
		problems = append(problems, fmt.Errorf("%s were opened for %s, because %s is not set; docs/setup.md explains how to create it", none, strings.Join(closed, ", "), writeTokenVariable))
	}
	return published, errors.Join(problems...)
}

// decisionTime is for all repositories together. What did not fit, a later run finds,
// as long as a pull request was closed in the last 90 days.
const decisionTime = 2 * time.Minute

// writeDecisions writes down what people decided about pull requests, as facts of
// their repositories. Without a file about a repository, what is known about it stays,
// so it writes none when it could not read everything. It comes last, and what fails
// is only a warning: nobody should miss an issue because of it.
func (a *App) writeDecisions(ctx context.Context, cfg config.Config, folder string, limit time.Duration) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	log := a.logger()
	publishers := map[string]*publish.Publisher{} // by owner
	var repositories []string
	for _, repository := range cfg.Repositories {
		owner, _, _ := strings.Cut(repository.Name, "/")
		if _, known := publishers[owner]; !known {
			key, err := a.keys().Write(ctx, owner)
			if err == nil && key.Token == "" {
				err = fmt.Errorf("%s is not set", writeTokenVariable)
			}
			if err != nil {
				log.Warn("could not ask what people decided", "owner", owner, "error", err)
				publishers[owner] = nil
				continue
			}
			publishers[owner] = &publish.Publisher{GitHub: a.github(key.Token)}
		}
		if publishers[owner] != nil {
			repositories = append(repositories, repository.Name)
		}
	}
	// In the order of the configuration, the last ones could miss their turn each time.
	rand.Shuffle(len(repositories), func(i, j int) {
		repositories[i], repositories[j] = repositories[j], repositories[i]
	})
	var found, late atomic.Int64
	_ = parallel.Run(ctx, len(repositories), 4, func(ctx context.Context, i int) error {
		name, now := repositories[i], time.Now()
		owner, _, _ := strings.Cut(name, "/")
		decisions, err := publishers[owner].Decisions(ctx, name, now)
		if err == nil {
			err = memory.Decide(folder, name, decisions, now)
		}
		switch {
		case err == nil:
			found.Add(int64(len(decisions)))
		case ctx.Err() != nil:
			late.Add(1)
		default:
			log.Warn("could not write down what people decided", "repository", name, "error", err)
		}
		return nil // so that the others go on
	})
	if late.Load() > 0 {
		log.Warn("there was no time to read all that people decided", "repositories", late.Load())
	}
	fmt.Fprintf(a.Stdout, "Decisions of people about pull requests: %d.\n", found.Load())
}

func (a *App) track(ctx context.Context, cfg config.Config, results bundle.Bundle, setAside string, published []publish.Result) error {
	issues, err := a.tracker(ctx, cfg)
	if err != nil {
		return err
	}
	if err := issues.Check(ctx); err != nil { // or both steps below would say the same
		return err
	}
	summary, err := issues.Sync(ctx, results, published)
	fmt.Fprintf(a.Stdout, "Tracking issues: %d created, %d updated, %d closed, %d waiting for a later run.\n",
		summary.Created, summary.Updated, summary.Closed, summary.Waiting)
	if summary.OnlyInTools > 0 {
		fmt.Fprintf(a.Stdout, "No issue for %s that only development tools have.\n", report.Count(summary.OnlyInTools, "more vulnerability"))
	}
	return errors.Join(err, issues.Settle(ctx, setAside, results.Spent()))
}
