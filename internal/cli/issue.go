package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"time"

	"github.com/yezz123/mendwire/internal/agent"
	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/pipeline"
	"github.com/yezz123/mendwire/internal/scanner"
	"github.com/yezz123/mendwire/internal/tracker"
)

// A person can ask about an issue in tracker.repository. Two jobs answer:
// `mendwire triage --issue` asks the agent and saves what it says, and
// `mendwire publish --issue` writes the comment.

// triageIssue looks at what an issue asks, and saves the results for publish.
// It only reads from GitHub. A failure is saved too, so that publish can say so
// under the issue, because nobody watches the workflow.
func (a *App) triageIssue(ctx context.Context, options triageOptions) error {
	cfg, err := centralConfig(options.configPath, nil)
	if err != nil {
		return err
	}
	if cfg.Tracker.Repository == "" {
		return errors.New("--issue needs tracker.repository in the configuration")
	}
	cfg.Triage.Model = cmp.Or(options.model, cfg.Triage.Model)
	if options.maxCost > 0 {
		cfg.Triage.MaxBudgetUSD = options.maxCost
	}
	issues, err := a.tracker(cfg)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(options.output, 0o750); err != nil {
		return err
	}
	request, err := issues.Request(ctx, options.issue)
	if err != nil {
		return err
	}
	results := bundle.Bundle{StartedAt: time.Now().UTC()}
	results.Repositories, err = a.look(ctx, cfg, request, options.memory)
	if err != nil {
		results.Repositories = nil
		for _, name := range request.Repositories {
			results.Repositories = append(results.Repositories, bundle.Repository{Name: name, Error: err.Error()})
		}
	}
	results.FinishedAt = time.Now().UTC()
	if err := errors.Join(err, bundle.Write(options.output, results)); err != nil {
		return err
	}
	cost := 0.0
	for _, repository := range results.Repositories {
		cost += repository.Triage.CostUSD
	}
	_, err = fmt.Fprintf(a.Stdout, "Looked into issue %d. Cost: $%.2f. `mendwire publish --issue %d` writes the answer.\n", options.issue, cost, options.issue)
	return err
}

func (a *App) look(ctx context.Context, cfg config.Config, request tracker.Request, memory string) ([]bundle.Repository, error) {
	reader := &agent.Reader{Host: a.host(cfg)}
	if err := reader.Ready(); err != nil {
		return nil, fmt.Errorf("the agent cannot run: %w", err)
	}
	engine := a.engine(cfg)
	remembered := pipeline.LoadMemory(memory)
	runner := &pipeline.Pipeline{
		Config: cfg, Engine: engine, Tools: a.Runner, Triager: a.triager(cfg, engine, reader, remembered),
		Scanner:  &scanner.Scanner{Tools: a.Runner, Config: cfg.Scanners},
		CloneURL: a.cloneURL, ReadToken: a.Getenv(readTokenVariable), Log: a.logger(),
	}
	wanted := slices.DeleteFunc(slices.Clone(cfg.Repositories), func(r config.Repository) bool { return !slices.Contains(request.Repositories, r.Name) })
	results, err := runner.Look(ctx, wanted, cmp.Or(request.Text, "A person asks to look at this again."), request.Covers)
	if err == nil && memory != "" {
		err = remembered.Save(memory)
	}
	return results, err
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
	if err := errors.Join(issues.Reply(ctx, request, results.Repositories), issues.AddCost(ctx, results.StartedAt, results.CostUSD())); err != nil {
		return err
	}
	_, err = fmt.Fprintf(a.Stdout, "Answered issue %d.\n", issue)
	return err
}
