package publish

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/gitx"
	"github.com/yezz123/mendwire/internal/httpx"
	"github.com/yezz123/mendwire/internal/proposal"
	"github.com/yezz123/mendwire/internal/triage"
)

// maxCommitSize is how large the files of one commit may be together.
const maxCommitSize = 32 << 20

// prepare applies the patch to the current state of the base branch and
// collects the files to commit.
func (p *Publisher) prepare(ctx context.Context, repository config.Repository, patch string) (github.Commit, string, error) {
	work, err := os.MkdirTemp("", "mendwire-publish-")
	if err != nil {
		return github.Commit{}, "", err
	}
	defer os.RemoveAll(work)
	repo, err := gitx.Clone(ctx, p.Runner, p.CloneURL(repository.Name), repository.Branch, p.Token, filepath.Join(work, "repo"))
	if err != nil {
		return github.Commit{}, "", err
	}
	base, err := repo.Branch(ctx)
	if err != nil {
		return github.Commit{}, "", err
	}
	commit, err := collect(ctx, repo, patch)
	return commit, base, err
}

// collect applies a patch to a new checkout, checks what it changes, and returns the
// commit that does the same.
func collect(ctx context.Context, repo *gitx.Repo, patch string) (github.Commit, error) {
	var commit github.Commit
	var err error
	if commit.Parent, err = repo.Head(ctx); err != nil {
		return github.Commit{}, err
	}
	if err := repo.Apply(ctx, patch); err != nil {
		return github.Commit{}, fmt.Errorf("the project changed since the run, so the next run will try again: %w", err)
	}
	files, err := repo.Changed(ctx)
	if err != nil {
		return github.Commit{}, err
	}
	if err := allowed(files); err != nil {
		return github.Commit{}, err
	}
	if modes, err := repo.ModeChanges(ctx); err != nil {
		return github.Commit{}, err
	} else if len(modes) > 0 {
		return github.Commit{}, fmt.Errorf("the change alters file types or permissions: %s", strings.Join(modes, ", "))
	}
	commit.Files, commit.Deleted, err = repo.Contents(ctx, maxCommitSize)
	return commit, err
}

// allowed refuses files that Mendwire may not change, and names that GitHub
// would store in another way.
func allowed(files []string) error {
	if touched := bundle.Protected(files); len(touched) > 0 {
		return fmt.Errorf("the change touches protected files: %s", strings.Join(touched, ", "))
	}
	for _, file := range files {
		if !utf8.ValidString(file) {
			return fmt.Errorf("the file name %q is not UTF-8", file)
		}
	}
	return nil
}

// open makes a new pull request.
func (p *Publisher) open(ctx context.Context, commit github.Commit, base string, item bundle.Fix, answers []triage.Answer, next proposal.Record, result *Result) error {
	name, branch := commit.Repository, proposal.Branch(item.Plan)
	head, err := p.stage(ctx, commit, branch)
	if err != nil {
		return err
	}
	defer p.unstage(ctx, name, branch)

	next.Head = head
	text, err := describe(item, answers, p.howToAsk(), &next)
	if err != nil {
		return err
	}
	created, err := p.create(ctx, name, head, github.NewPullRequest{
		Title: title(item), Body: text, Head: branch, Base: base, Draft: item.Plan.Workaround || next.Broken,
	})
	if err != nil {
		return err
	}
	result.Status, result.URL, result.Closed, result.Open = StatusCreated, created.URL, false, &next
	return nil
}

// create makes the branch of a pull request, and then the pull request.
func (p *Publisher) create(ctx context.Context, repository, head string, request github.NewPullRequest) (github.PullRequest, error) {
	err := p.GitHub.CreateBranch(ctx, repository, request.Head, head)
	if httpx.HasStatus(err, http.StatusUnprocessableEntity) {
		// The branch of an earlier pull request that is closed or merged.
		err = p.GitHub.MoveBranch(ctx, repository, request.Head, head)
	}
	if err != nil {
		return github.PullRequest{}, err
	}
	created, err := p.GitHub.CreatePullRequest(ctx, repository, request)
	if request.Draft && httpx.HasStatus(err, http.StatusUnprocessableEntity) {
		request.Draft = false // drafts need a paid plan in private repositories
		created, err = p.GitHub.CreatePullRequest(ctx, repository, request)
	}
	return created, err
}

// update puts a new version into an open pull request. The branch moves last.
// When a run stops before that, the record in the text says so, and the next run
// does everything again.
func (p *Publisher) update(ctx context.Context, commit github.Commit, item bundle.Fix, answers []triage.Answer, existing proposal.Proposal, next proposal.Record, result *Result) error {
	name, branch := commit.Repository, proposal.Branch(item.Plan)
	head, err := p.stage(ctx, commit, branch)
	if err != nil {
		return err
	}
	defer p.unstage(ctx, name, branch)

	// All this took a while, so look again. A gap of about a second is left: what
	// somebody pushes between this and the move of the branch gets lost.
	pull, err := p.GitHub.PullRequest(ctx, name, existing.PullRequest.Number)
	if err != nil {
		return err
	}
	if pull.State != "open" || pull.Head.SHA != existing.PullRequest.Head.SHA {
		result.show(proposal.Read(pull, item.Plan))
		result.Status, result.Reason = StatusSkipped, proposal.Edited.Settled()
		return nil
	}

	next.Head = head
	next = follow(existing.Record, next, item, pull.Draft)
	text, err := describe(item, answers, p.startsAgain(existing.Record, item)+p.howToAsk(), &next)
	if err != nil {
		return err
	}
	if err := p.GitHub.UpdatePullRequest(ctx, name, pull.Number, title(item), text); err != nil {
		return err
	}
	if err := p.move(ctx, name, pull, next); err != nil {
		return err
	}
	pull.Title, pull.Body, next.Last = title(item), text, nil
	result.Status, result.Open, result.ChecksFail = StatusUpdated, &next, false // the checks start again
	if item.Checks != nil {
		if _, err := p.GitHub.CreateComment(ctx, name, pull.Number, repairedText(item)); err != nil {
			return err
		}
	}
	return p.ready(ctx, name, pull, next)
}

// follow completes the record of a version that replaces the last one in an open
// pull request.
func follow(last, next proposal.Record, item bundle.Fix, draft bool) proposal.Record {
	next.Broken = next.Broken && (drafted(last) || !draft)
	next.Drafted = draft && drafted(last) && !next.Broken // until it is ready again
	if item.Checks != nil {
		next.Repairs = last.Repairs + 1
		next.Answered = last.Answered // it starts from what the agent changed after a review
	}
	next.Rounds = last.Rounds
	// If the update stops before the branch moves, the version before is still
	// there. But its text is gone, and it may have become a draft. The text has
	// room for only one list of files.
	last.Plan, last.Patch, last.Files, last.Broken = "", "", nil, last.Broken || next.Broken
	next.Last = &last
	return next
}

// move points the branch of a pull request at the new version, which the text
// describes already.
func (p *Publisher) move(ctx context.Context, repository string, pull github.PullRequest, next proposal.Record) error {
	hidden := next.Broken && !pull.Draft && p.setDraft(ctx, repository, pull, true) // so that nobody merges the new version
	err := p.GitHub.MoveBranch(ctx, repository, pull.Head.Ref, next.Head)
	if refused(err) {
		p.takeBack(ctx, repository, pull, hidden)
	}
	return err
}

// refused reports whether GitHub said no, so that nothing has changed. After any other
// error, it can have done what it was asked for.
func refused(err error) bool {
	status, ok := errors.AsType[*httpx.StatusError](err)
	return ok && status.Code < http.StatusInternalServerError
}

// takeBack makes a pull request what it was, after GitHub refused to move its
// branch.
func (p *Publisher) takeBack(ctx context.Context, repository string, pull github.PullRequest, hidden bool) {
	if hidden && !p.setDraft(ctx, repository, pull, false) {
		return // only the record in the new text says whose draft it is
	}
	if err := p.GitHub.UpdatePullRequest(ctx, repository, pull.Number, pull.Title, pull.Body); err != nil {
		p.Log.Warn("could not put the text of a pull request back", "repository", repository, "pull_request", pull.Number, "error", err)
	}
}

// drafted reports whether Mendwire made a pull request a draft. One that a
// person made a draft stays one.
func drafted(record proposal.Record) bool { return record.Drafted || record.Broken }

// stage creates the commit on a temporary branch, which unstage deletes. The
// pull request's own branch can then move to it in one step. Resetting that
// branch first would make GitHub close the pull request.
func (p *Publisher) stage(ctx context.Context, commit github.Commit, branch string) (string, error) {
	name := commit.Repository
	commit.Branch = temporary(branch)
	switch err := p.GitHub.CreateBranch(ctx, name, commit.Branch, commit.Parent); {
	case httpx.HasStatus(err, http.StatusUnprocessableEntity): // left behind by an interrupted run
		if err := p.GitHub.MoveBranch(ctx, name, commit.Branch, commit.Parent); err != nil {
			return "", fmt.Errorf("reset branch: %w", err)
		}
	case err != nil:
		return "", fmt.Errorf("create branch: %w", err)
	}
	head, err := p.GitHub.CreateCommit(ctx, commit)
	if err != nil {
		p.unstage(ctx, name, branch)
	}
	return head, err
}

// unstage deletes the temporary branch, also when the run stops.
func (p *Publisher) unstage(ctx context.Context, repository, branch string) {
	p.drop(ctx, repository, temporary(branch))
}

func (p *Publisher) drop(ctx context.Context, repository, branch string) {
	if err := p.GitHub.DeleteBranch(context.WithoutCancel(ctx), repository, branch); err != nil {
		p.Log.Warn("could not delete a branch", "repository", repository, "branch", branch, "error", err)
	}
}

// temporary returns a name that no update has. A name such as "vercel-next"
// would be the branch of @vercel/next.
func temporary(branch string) string {
	return "mendwire/next/" + strings.TrimPrefix(branch, "mendwire/")
}
