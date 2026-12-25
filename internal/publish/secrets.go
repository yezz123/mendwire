package publish

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/glob"
	"github.com/yezz123/mendwire/internal/leak"
	"github.com/yezz123/mendwire/internal/proposal"
)

// secretBranch holds the change for all revoked secrets of a repository.
const secretBranch = "mendwire/secrets"

// replaced is a string that became a variable.
type replaced struct {
	leak.Change
	File string
}

// ReplaceSecrets opens or updates one pull request for each repository whose code
// has a revoked secret. The person who revoked it says so in the central
// configuration, with the name of the variable. The bundle only names the places,
// and the publisher makes the change itself. In a public repository, a pull
// request would show attackers where to look, so there the result says what to
// write.
func (p *Publisher) ReplaceSecrets(ctx context.Context, results bundle.Bundle) ([]Result, error) {
	return p.eachRepository(ctx, results, func(configured config.Repository, repository bundle.Repository) []Result {
		if len(repository.Secrets.Changes) == 0 {
			return nil
		}
		result := Result{Package: "secrets", Secrets: true}
		if err := p.replaceSecrets(ctx, results.StartedAt, configured, repository.Secrets.Changes, &result); err != nil {
			result.Status, result.Reason = StatusFailed, err.Error()
		}
		return []Result{result}
	})
}

func (p *Publisher) replaceSecrets(ctx context.Context, started time.Time, repository config.Repository, changes []bundle.SecretChange, result *Result) error {
	entries, exclude := p.Config.RevokedIn(repository.Name), p.Config.Reading(repository).Exclude
	changes = slices.DeleteFunc(slices.Clone(changes), func(change bundle.SecretChange) bool {
		named := slices.ContainsFunc(entries, func(r config.Revoked) bool { return r.Path == change.File })
		return !named || glob.MatchAny(exclude, change.File)
	})
	wanted := batch{branch: secretBranch, changes: digestSecrets(changes), make: func(ctx context.Context) (batched, error) {
		commit, base, done, err := p.withoutSecrets(ctx, repository, entries, changes)
		return batched{
			commit: commit, base: base, title: secretTitle(done), repairs: countSecrets(done),
			describe: func(record proposal.Batch) (string, error) {
				return describeSecrets(repository.Name, commit.Parent, done, record)
			},
		}, err
	}}
	found, err := p.GitHub.Repository(ctx, repository.Name)
	if err == nil && found.Private || wanted.changes == "" {
		return p.propose(ctx, started, repository, wanted, result)
	}
	result.Status, result.Reason = StatusSkipped, "the repository is public, so there is no pull request"
	if err != nil {
		p.Log.Warn("could not tell whether the repository is private, so there is no pull request about its secrets", "repository", repository.Name, "error", err)
		result.Reason = "nobody could tell whether the repository is private, so there is no pull request"
	}
	commit, _, done, err := p.withoutSecrets(ctx, repository, entries, changes)
	if err != nil {
		return err
	}
	result.Change = secretPlaces(repository.Name, commit.Parent, done)
	if p.Config.Tracker.Repository != "" {
		result.Reason += "; the tracking issue says what to write"
	}
	return nil
}

// withoutSecrets makes the change in a fresh checkout. It checks everything that
// the bundle says: that a person revoked exactly the text in each place, and that
// the file is then the one that Gitleaks has seen.
func (p *Publisher) withoutSecrets(ctx context.Context, repository config.Repository, entries []config.Revoked, changes []bundle.SecretChange) (commit github.Commit, base string, done []replaced, err error) {
	repo, commit, base, remove, err := p.fresh(ctx, repository)
	if err != nil {
		return commit, "", nil, err
	}
	defer remove()
	var wanted []string
	for _, change := range changes {
		wanted = append(wanted, change.File)
	}
	if err := allowed(wanted); err != nil {
		return commit, "", nil, err
	}
	entries = slices.DeleteFunc(slices.Clone(entries), func(r config.Revoked) bool { return !slices.Contains(wanted, r.Path) })
	known, _, err := leak.Load(ctx, p.Runner, p.CloneURL(repository.Name), p.Token, entries) // without an entry, a place fails
	if err != nil {
		return commit, "", nil, err
	}
	for _, change := range changes {
		made, err := replaceIn(repo.Dir, change, known)
		if err != nil {
			return commit, "", nil, fmt.Errorf("%s: %w", change.File, err)
		}
		done = append(done, made...)
	}
	if err := onlyThese(ctx, repo, wanted); err != nil {
		return commit, "", nil, err
	}
	commit.Message = secretMessage(len(done))
	commit.Files, commit.Deleted, err = repo.Contents(ctx, maxCommitSize)
	return commit, base, done, err
}

func replaceIn(dir string, change bundle.SecretChange, known []leak.Revoked) ([]replaced, error) {
	content, err := leak.Read(dir, change.File)
	if err != nil {
		return nil, err
	}
	changes, err := leak.Changes(known, change.File, content, change.Places)
	if err != nil {
		return nil, fmt.Errorf("%w; if the project changed since the run, the next run will try again", err)
	}
	changed, err := leak.Replace(change.File, content, changes)
	if err != nil {
		return nil, err
	}
	if leak.Sum(changed) != change.After {
		return nil, errors.New("the project changed since the run, so the next run will try again")
	}
	var done []replaced
	for _, made := range changes {
		done = append(done, replaced{made, change.File})
	}
	return done, leak.Write(dir, change.File, changed)
}

// countSecrets tells secrets apart by the entries about them. So another one in the
// same file is new, and the same one in another line is not.
func countSecrets(done []replaced) map[string]int {
	count := map[string]int{}
	for _, change := range done {
		count[short("secret", change.File, change.Variable, strconv.Itoa(change.Entry.Line), change.Entry.Commit)]++
	}
	return count
}

func digestSecrets(changes []bundle.SecretChange) string {
	if len(changes) == 0 {
		return ""
	}
	var parts []string
	for _, change := range changes {
		parts = append(parts, change.File, change.After, fmt.Sprint(change.Places))
	}
	return short(strings.Join(parts, "\x00"))
}
