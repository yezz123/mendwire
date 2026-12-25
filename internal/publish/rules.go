package publish

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/gitx"
	"github.com/yezz123/mendwire/internal/httpx"
	"github.com/yezz123/mendwire/internal/marker"
	"github.com/yezz123/mendwire/internal/proposal"
)

// batch is a change that is not about a package. There is one pull request for each
// branch, and it is always a draft.
type batch struct {
	branch string
	// changes identifies what the run has checked. It is empty when the
	// configuration no longer asks for any of it.
	changes string
	// make makes the change in a fresh checkout.
	make func(context.Context) (batched, error)
	// hint explains why GitHub may refuse the commit.
	hint string
}

// batched is a change that is ready for a pull request.
type batched struct {
	commit github.Commit
	base   string
	title  string
	// repairs counts what changes, by a name that stays the same when lines move.
	repairs map[string]int
	// describe writes the text of the pull request.
	describe func(proposal.Batch) (string, error)
}

// eachRepository handles the repositories of a bundle that are in the
// configuration. The function returns what it did.
func (p *Publisher) eachRepository(ctx context.Context, results bundle.Bundle, handle func(config.Repository, bundle.Repository) []Result) ([]Result, error) {
	var all []Result
	for _, repository := range results.Repositories {
		configured, known := p.Config.Repository(repository.Name)
		if !known {
			return all, fmt.Errorf("the bundle contains %s, which is not in the configuration", repository.Name)
		}
		made := handle(configured, repository)
		if err := ctx.Err(); err != nil {
			return all, err
		}
		for _, result := range made {
			result.Repository = repository.Name
			p.Log.Info("published", "repository", result.Repository, "package", result.Package,
				"status", result.Status, "url", result.URL, "reason", result.Reason)
			all = append(all, result)
		}
	}
	return all, nil
}

// propose decides what to do about such a change of one repository, and does it.
func (p *Publisher) propose(ctx context.Context, started time.Time, repository config.Repository, change batch, result *Result) error {
	pulls, err := p.GitHub.PullRequests(ctx, repository.Name, change.branch)
	if err != nil {
		return err
	}
	var pull github.PullRequest // the last one, unless it is merged
	var last proposal.Batch
	readable := false
	if len(pulls) > 0 && pulls[0].MergedAt == nil {
		pull = pulls[0]
		if readable = marker.Read(pull.Body, &last); !readable {
			last = proposal.Batch{}
		}
		result.URL, result.Closed = pull.URL, pull.State != "open"
	}
	if change.changes == "" {
		result.Status, result.Reason = StatusSkipped, "the configuration has changed since the run, and now leaves these problems out"
		return nil
	}
	next := proposal.Batch{Changes: change.changes, Run: started, Plain: last.Plain}
	isOpen := pull.State == "open"
	switch {
	case isOpen && !last.Made(pull.Head.SHA):
		result.Status, result.Reason = StatusSkipped, proposal.Edited.Settled()
		return nil
	case last.Run.After(started) && last.Run.Before(time.Now()): // else its clock was wrong
		result.Status, result.Reason = StatusSkipped, "a newer run has already changed the pull request"
		return nil
	case isOpen && last.Changes == next.Changes && last.Head == pull.Head.SHA:
		result.Status = StatusUnchanged
		return nil
	}

	made, err := change.make(ctx)
	if err != nil {
		return err
	}
	next.Repairs = made.repairs
	if result.Closed && (!readable || !next.HasNew(last)) {
		result.Status, result.Reason = StatusSkipped, "a pull request with these repairs was closed"
		return nil
	}
	var there string // the branch of an earlier pull request
	if !isOpen {
		if there, err = p.GitHub.BranchHead(ctx, repository.Name, change.branch); err != nil {
			return err
		}
		if merged := len(pulls) > 0 && pulls[0].MergedAt != nil && pulls[0].Head.SHA == there; there != "" && !merged && !last.Made(there) {
			result.Status, result.Reason = StatusSkipped, "the branch "+change.branch+" has commits that are not from Mendwire, so delete it to get these repairs"
			return nil
		}
	}
	head, err := p.stage(ctx, made.commit, change.branch)
	if err != nil {
		return fmt.Errorf("%w%s", err, change.hint)
	}
	defer p.unstage(ctx, repository.Name, change.branch)
	next.Head = head
	if !isOpen {
		text, err := made.describe(next)
		if err != nil {
			return err
		}
		created, err := p.create(ctx, repository.Name, head, github.NewPullRequest{Title: made.title, Body: text, Head: change.branch, Base: made.base, Draft: true})
		if err != nil {
			if status, ok := errors.AsType[*httpx.StatusError](err); ok && status.Code < http.StatusInternalServerError && there == "" {
				p.drop(ctx, repository.Name, change.branch) // the next run would not know whose it is
			}
			return err
		}
		result.Status, result.URL, result.Closed = StatusCreated, created.URL, false
		if created.Draft {
			return nil
		}
		next.Plain = true
		if text, err = made.describe(next); err != nil {
			return err
		}
		return p.GitHub.UpdatePullRequest(ctx, repository.Name, created.Number, made.title, text)
	}

	// All this took a while, so look again, as for an update of a package.
	current, err := p.GitHub.PullRequest(ctx, repository.Name, pull.Number)
	if err != nil {
		return err
	}
	if current.State != "open" || current.Head.SHA != pull.Head.SHA {
		result.Status, result.Reason, result.Closed = StatusSkipped, proposal.Edited.Settled(), current.State != "open"
		return nil
	}
	next.Last = current.Head.SHA
	text, err := made.describe(next)
	if err != nil {
		return err
	}
	// Somebody may have read the version before, but not this one.
	if !current.Draft && !p.setDraft(ctx, repository.Name, current, true) && !last.Plain {
		return errors.New("GitHub did not make the pull request a draft again, so it keeps the version before")
	}
	if err := p.GitHub.UpdatePullRequest(ctx, repository.Name, current.Number, made.title, text); err != nil {
		return err
	}
	if err := p.GitHub.MoveBranch(ctx, repository.Name, change.branch, head); err != nil {
		return err
	}
	result.Status = StatusUpdated
	return nil
}

func short(parts ...string) string {
	sum := sha256.Sum256(fmt.Appendf(nil, "%q", parts))
	return hex.EncodeToString(sum[:8])
}

// fresh makes a checkout, which remove deletes again. The commit has its
// repository and its parent.
func (p *Publisher) fresh(ctx context.Context, repository config.Repository) (repo *gitx.Repo, commit github.Commit, base string, remove func(), err error) {
	work, err := os.MkdirTemp("", "mendwire-publish-")
	if err != nil {
		return nil, commit, "", nil, err
	}
	remove = func() { _ = os.RemoveAll(work) }
	defer func() {
		if err != nil {
			remove()
		}
	}()
	repo, err = gitx.Clone(ctx, p.Runner, p.CloneURL(repository.Name), repository.Branch, p.Token, filepath.Join(work, "repo"))
	if err != nil {
		return nil, commit, "", nil, err
	}
	commit.Repository = repository.Name
	if commit.Parent, err = repo.Head(ctx); err != nil {
		return nil, commit, "", nil, err
	}
	base, err = repo.Branch(ctx)
	return repo, commit, base, remove, err
}

// onlyThese makes sure that a checkout differs in certain files, and in nothing
// else.
func onlyThese(ctx context.Context, repo *gitx.Repo, wanted []string) error {
	files, err := repo.Changed(ctx)
	if err != nil {
		return err
	}
	slices.Sort(files)
	if !slices.Equal(files, slices.Sorted(slices.Values(wanted))) {
		return fmt.Errorf("the repair changes other files than it should: %s", strings.Join(files, ", "))
	}
	modes, err := repo.ModeChanges(ctx)
	if err == nil && len(modes) > 0 {
		err = fmt.Errorf("the repair alters file types or permissions: %s", strings.Join(modes, ", "))
	}
	return err
}
