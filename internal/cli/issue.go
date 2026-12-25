package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/pipeline"
	"github.com/yezz123/mendwire/internal/tracker"
	"github.com/yezz123/mendwire/internal/triage"
)

// A person can ask about an issue in tracker.repository. Two jobs answer:
// `mendwire triage --issue` asks the agent and saves what it says, and
// `mendwire publish --issue` writes the comment.

// issueNumber is the value of --issue. It refuses 0, which stands for no issue.
type issueNumber int

func (n *issueNumber) String() string { return strconv.Itoa(int(*n)) }
func (n *issueNumber) Type() string   { return "number" }

func (n *issueNumber) Set(text string) error {
	number, err := strconv.Atoi(text)
	if err != nil || number < 1 {
		return errors.New("this must be the number of an issue")
	}
	*n = issueNumber(number)
	return nil
}

// triageIssue looks at what an issue asks, and saves the results for publish.
// It only reads from GitHub. A failure is saved too, so that publish can say so
// under the issue, because nobody watches the workflow.
func (a *App) triageIssue(ctx context.Context, options triageOptions) error {
	cfg, err := centralConfig(options.configPath, nil)
	if err != nil {
		return err
	}
	options.apply(&cfg)
	allowance, err := a.openPurse(cfg, options.allowance)
	if err != nil {
		return err
	}
	issues, err := a.tracker(ctx, cfg)
	if err != nil {
		return err
	}
	if err := bundle.Prepare(options.output); err != nil {
		return err
	}
	results := bundle.Bundle{StartedAt: time.Now().UTC(), Issue: options.issue}
	request, err := issues.Request(ctx, options.issue)
	if err != nil {
		return errors.Join(err, saveNothing(options.output, results, allowance))
	}
	memory := pipeline.LoadMemory(options.memory)
	corrections := issues.Corrected(ctx) // GitHub gives this job the issues, and it runs no code of a project
	results.Repositories, err = a.look(ctx, cfg, request, memory, corrections)
	if err != nil && len(results.Repositories) == 0 { // it could not even start
		for _, name := range request.Repositories {
			results.Repositories = append(results.Repositories, bundle.Repository{Name: name, Error: err.Error()})
		}
	}
	results.FinishedAt, results.Jobs = time.Now().UTC(), a.purse.Jobs()
	if err := errors.Join(err, bundle.Write(options.output, results)); err != nil {
		return err
	}
	next := fmt.Sprintf("mendwire publish --issue %d", options.issue)
	if options.output != defaultResults {
		next += fmt.Sprintf(" --input %q", options.output)
	}
	if options.configPath != "" {
		next += fmt.Sprintf(" --config %q", options.configPath)
	}
	fmt.Fprintf(a.Stdout, "Looked into issue %d. Cost: $%.2f. `%s` writes the answer.\n", options.issue, results.CostUSD(), next)
	for _, note := range a.moneyNotes(cfg) {
		fmt.Fprintln(a.Stdout, note)
	}
	return nil
}

func (a *App) look(ctx context.Context, cfg config.Config, request tracker.Request, memory *pipeline.Memory, corrections triage.Corrections) ([]bundle.Repository, error) {
	runner := a.pipeline(cfg, memory)
	runner.Corrections = corrections
	triager, err := a.triager(cfg, runner.Engine, memory)
	if err != nil {
		return nil, fmt.Errorf("the agent cannot run: %w", err)
	}
	runner.Triager = triager
	wanted := slices.DeleteFunc(slices.Clone(cfg.Repositories), func(r config.Repository) bool { return !slices.Contains(request.Repositories, r.Name) })
	results, err := runner.Look(ctx, wanted, cmp.Or(request.Text, "A person asks to look at this again."), request.Covers)
	if why := a.purse.Why(); why != "" { // the person who asked has to know it
		for i := range results {
			if triaged := &results[i].Triage; triaged.Waiting > 0 {
				triaged.Problems = append(triaged.Problems, why)
			}
		}
	}
	return results, err
}

const noLook = "I could not look into this. The log of the workflow says why.\n"

// reply answers the issue in which a person asked the agent to look at
// something. It answers without results too, so that nobody waits in vain.
func (a *App) reply(ctx context.Context, cfg config.Config, input, setAside string, issue int) error {
	issues, err := a.tracker(ctx, cfg)
	if err != nil {
		return err
	}
	request, err := issues.Request(ctx, issue)
	if err != nil {
		return err
	}
	results, err := readResults(cfg, input)
	if err != nil {
		return errors.Join(err, issues.Reply(ctx, request, noLook))
	}
	if results.Issue != issue {
		return fmt.Errorf("the results in %s are not about issue %d", input, issue)
	}
	settled := issues.Settle(ctx, setAside, results.Spent())
	if len(results.Repositories) == 0 {
		return errors.Join(settled, issues.Reply(ctx, request, noLook))
	}
	err = errors.Join(issues.Answer(ctx, request, results.Repositories), settled)
	if time.Since(results.FinishedAt) <= maxAge {
		err = errors.Join(err, issues.Refresh(ctx, request, results))
	}
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(a.Stdout, "Answered issue %d.\n", issue)
	return err
}
