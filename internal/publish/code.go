package publish

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/gitx"
	"github.com/yezz123/mendwire/internal/glob"
	"github.com/yezz123/mendwire/internal/proposal"
	"github.com/yezz123/mendwire/internal/scanner"
	"github.com/yezz123/mendwire/internal/triage"
)

// RepairCode opens or updates a draft pull request for each mistake in the
// projects' own code that the agent has repaired. In a public repository, that
// would show attackers a weak spot that is still open, so there the result holds
// the change.
func (p *Publisher) RepairCode(ctx context.Context, dir string, results bundle.Bundle) ([]Result, error) {
	if !p.Config.RepairsCode() {
		return nil, nil
	}
	return p.eachRepository(ctx, results, func(configured config.Repository, repository bundle.Repository) []Result {
		if len(repository.CodeRepairs) == 0 {
			return nil
		}
		found, err := p.GitHub.Repository(ctx, repository.Name)
		if err != nil {
			p.Log.Warn("could not tell whether the repository is private, so there is no pull request that repairs its code", "repository", repository.Name, "error", err)
		}
		private := err == nil && found.Private
		ready := 0 // together with the updates
		for _, item := range repository.Fixes {
			if item.Patch != "" {
				ready++
			}
		}
		var made []Result
		for _, repair := range repository.CodeRepairs {
			result := Result{Package: "code/" + repair.Rule, Code: &repair}
			if repair.Patch != "" {
				ready++
			}
			var err error
			switch {
			case repair.Patch == "":
				if !private || !p.earlier(ctx, repository.Name, repair, &result) {
					continue // the summary of the run says why there is none
				}
			case !p.wantsCode(configured, repair):
				result.Status, result.Reason = StatusSkipped, "the configuration has changed since the run, and now leaves this mistake out"
			case ready > p.Config.Limits.PullRequests:
				result.Status, result.Reason = StatusSkipped, "over the limit for one run"
			case !private:
				err = p.hide(dir, repair.Patch, "repair", &result)
			default:
				err = p.proposeCode(ctx, results.StartedAt, dir, configured, repository, repair, &result)
			}
			if err != nil {
				result.Status, result.Reason = StatusFailed, err.Error()
			}
			made = append(made, result)
		}
		return made
	})
}

// earlier links the issue to a pull request of an earlier run, if there is one.
func (p *Publisher) earlier(ctx context.Context, repository string, repair bundle.CodeRepair, result *Result) bool {
	found, err := proposal.FindCode(ctx, p.GitHub, repository, repair)
	if err != nil {
		p.Log.Warn("could not look for the pull request that repairs a mistake", "repository", repository, "error", err)
	}
	result.Status, result.Reason, result.URL, result.Closed = StatusSkipped, repair.Skipped, found.URL, !found.Open
	return found.URL != ""
}

// wantsCode reports whether the configuration still asks for a repair. It can have
// changed since the run.
func (p *Publisher) wantsCode(repository config.Repository, repair bundle.CodeRepair) bool {
	places := scanner.Weaknesses{Found: repair.Weaknesses()}
	places.Exclude(p.Config.Reading(repository).Exclude)
	places.Accept(p.Config.IgnoredIn(repository.Name), time.Now())
	return len(places.Found) == len(repair.Lines) && places.Found[0].Severity >= p.Config.Threshold()
}

func (p *Publisher) proposeCode(ctx context.Context, started time.Time, dir string, configured config.Repository, repository bundle.Repository, repair bundle.CodeRepair, result *Result) error {
	path, err := bundle.PatchPath(dir, repair.Patch)
	if err != nil {
		return err
	}
	patch, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(patch)
	return p.propose(ctx, started, configured, batch{
		branch: proposal.CodeBranch(repair), changes: hex.EncodeToString(sum[:]),
		make: func(ctx context.Context) (batched, error) {
			commit, base, err := p.repairedCode(ctx, configured, path, repair)
			return batched{
				commit: commit, base: base, title: codeTitle(repair), repairs: map[string]int{proposal.CodeKey(repair): len(repair.Lines)},
				describe: func(record proposal.Batch) (string, error) {
					return describeCode(repository.Name, commit.Parent, repair, repair.Judgements(repository.Judged), record)
				},
			}, err
		},
	}, result)
}

// repairedCode makes the change in a fresh checkout. It cannot run the tests or
// Opengrep, because it can write, so it only makes sure that the change has the form
// of a repair.
func (p *Publisher) repairedCode(ctx context.Context, repository config.Repository, patch string, repair bundle.CodeRepair) (commit github.Commit, base string, err error) {
	repo, commit, base, remove, err := p.fresh(ctx, repository)
	if err != nil {
		return commit, "", err
	}
	defer remove()
	if err := repo.Apply(ctx, patch); err != nil {
		return commit, "", fmt.Errorf("the project changed since the run, so the next run will try again: %w", err)
	}
	if err := onlyRepair(ctx, repo, repair, p.Config.Reading(repository).Exclude); err != nil {
		return commit, "", err
	}
	commit.Message = codeMessage(repair)
	commit.Files, commit.Deleted, err = repo.Contents(ctx, maxCommitSize)
	return commit, base, err
}

// onlyRepair refuses a change that is more than new tests and code that Opengrep
// looks at.
func onlyRepair(ctx context.Context, repo *gitx.Repo, repair bundle.CodeRepair, exclude []string) error {
	files, err := repo.Changed(ctx)
	if err != nil {
		return err
	}
	if err := allowed(files); err != nil {
		return err
	}
	added, err := repo.Added(ctx)
	if err != nil {
		return err
	}
	code := 0
	for _, file := range files {
		switch isNew := slices.Contains(added, file) && slices.Contains(repair.Tests, file); {
		case triage.Declares(file), !isNew && (scanner.LeavesOut(file) || glob.MatchAny(exclude, file)):
			return fmt.Errorf("a repair must not touch %s", file)
		case !isNew:
			code++
		}
	}
	if code == 0 || len(files)-code != len(repair.Tests) {
		return errors.New("the change is not a repair with its test")
	}
	modes, err := repo.ModeChanges(ctx)
	if err == nil && len(modes) > 0 {
		err = fmt.Errorf("the change alters file types or permissions: %s", strings.Join(modes, ", "))
	}
	return err
}
