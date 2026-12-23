// Package publish turns a bundle into pull requests. It holds the write token,
// so it runs no project code: it applies patches, checks what they change, and
// commits through GitHub's API.
package publish

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/gitx"
	"github.com/yezz123/mendwire/internal/httpx"
	"github.com/yezz123/mendwire/internal/marker"
	"github.com/yezz123/mendwire/internal/proposal"
	"github.com/yezz123/mendwire/internal/triage"
)

const maxCommitSize = 32 << 20

// Publisher opens and updates pull requests.
type Publisher struct {
	GitHub   *github.Client
	Config   config.Config
	Tools    execx.Runner
	CloneURL func(name string) string
	Token    string
	Log      *slog.Logger
}

// Result says what happened to one update.
type Result struct {
	Repository string
	Package    string
	Ecosystem  string
	Status     Status
	URL        string
	Reason     string
	// Closed says that nobody has to review the last pull request any more: a
	// person closed it, or it is merged and there is a newer fix.
	Closed bool
	// Workaround is the vulnerability that a temporary change is for. An update
	// has none.
	Workaround string
	// Change is the text of a workaround that got no pull request.
	Change string
	// ChecksFail says that the project's own CI fails on the pull request.
	ChecksFail bool
}

// show takes over the last pull request, whose link only helps when it is about
// the same version.
func (r *Result) show(last proposal.Proposal) {
	if last.Status != proposal.None {
		r.URL = last.PullRequest.URL
	}
	inUse := r.Workaround != "" && last.PullRequest.MergedAt != nil
	r.Closed = last.PullRequest.State == "closed" && !inUse
}

// Status is the result of publishing one update.
type Status string

// Results of publishing.
const (
	StatusCreated   Status = "created"
	StatusUpdated   Status = "updated"
	StatusUnchanged Status = "unchanged"
	StatusSkipped   Status = "skipped" // a person decided otherwise, or there is nothing to propose
	StatusFailed    Status = "failed"
)

// errEdited means that a pull request is not only Mendwire's any more.
var errEdited = errors.New("someone else has worked on this pull request")

// Publish handles every update in the bundle. Problems with one update are
// recorded in its result and do not stop the others.
func (p *Publisher) Publish(ctx context.Context, dir string, results bundle.Bundle) ([]Result, error) {
	if p.Config.Mode != config.ModePullRequest {
		return nil, nil
	}
	var all []Result
	for _, repository := range results.Repositories {
		// The configuration comes from the repository's own checkout. The bundle
		// comes from a job that ran other people's code, so it cannot add targets.
		configured, known := p.Config.Repository(repository.Name)
		if !known {
			return all, fmt.Errorf("the bundle contains %s, which is not in the configuration", repository.Name)
		}
		made, err := p.updates(ctx, dir, configured, repository)
		all = append(all, made...)
		if err != nil {
			return all, err
		}
	}
	return all, nil
}

// updates handles one repository, up to the limit of pull requests.
func (p *Publisher) updates(ctx context.Context, dir string, configured config.Repository, found bundle.Repository) ([]Result, error) {
	mayExplain := p.mayExplain(ctx, found)
	var answers []triage.Answer
	if mayExplain && p.Config.Triage.Mode.Shows() {
		answers = found.Triage.Answers
	}
	var made []Result
	seen := map[string]bool{} // the branches, which have one pull request each
	ready := 0
	for _, item := range found.Fixes {
		branch := proposal.Branch(item.Plan)
		again := seen[branch]
		seen[branch] = true
		if item.Patch != "" {
			ready++
		}
		result := Result{Repository: found.Name, Package: item.Plan.Name, Ecosystem: item.Plan.Ecosystem}
		if item.Plan.Workaround {
			result.Workaround = item.Plan.Findings[0].Advisory.ID
		}
		var err error
		switch {
		case again:
			result.Status, result.Reason = StatusSkipped, "another result of this run has the same branch"
		case ready > p.Config.Limits.PullRequests && item.Patch != "":
			result.Status, result.Reason = StatusSkipped, "over the limit for one run"
		case item.Plan.Workaround && item.Patch != "" && !mayExplain:
			err = p.hide(dir, item.Patch, &result)
		default:
			err = p.publish(ctx, dir, configured, item, answers, &result)
		}
		if err != nil {
			result.Status, result.Reason = StatusFailed, err.Error()
		}
		if err := ctx.Err(); err != nil {
			return made, err
		}
		p.Log.Info("published", "repository", result.Repository, "package", result.Package,
			"status", result.Status, "url", result.URL, "reason", result.Reason)
		made = append(made, result)
	}
	return made, nil
}

// mayExplain reports whether pull requests may show how a vulnerability affects
// the project. In a public repository that would tell attackers how to get in,
// so there the answers and workarounds only appear in the tracking issues.
func (p *Publisher) mayExplain(ctx context.Context, repository bundle.Repository) bool {
	if len(repository.Triage.Answers) == 0 {
		return false // there is nothing to show
	}
	found, err := p.GitHub.Repository(ctx, repository.Name)
	if err != nil {
		p.Log.Warn("could not tell whether the repository is private, so its pull requests leave out the answers", "repository", repository.Name, "error", err)
		return false
	}
	return found.Private
}

// hide keeps a workaround out of a public repository, and says where it is. The
// tracking issue shows it, if there is one and it has room.
func (p *Publisher) hide(dir, name string, result *Result) error {
	const maxChange = 10_000
	path, err := bundle.PatchPath(dir, name)
	if err != nil {
		return err
	}
	patch, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	result.Status = StatusSkipped
	switch {
	case p.Config.Tracker.Repository == "":
		result.Reason = "the repository is public, so the workaround is only in the results of the run"
	case len(patch) > maxChange:
		result.Reason = "the repository is public, and the workaround is too long for the tracking issue, so it is only in the results of the run"
	default:
		result.Reason = "the repository is public, so the workaround is only in the tracking issue"
		result.Change = strings.ToValidUTF8(string(patch), "")
	}
	return nil
}

// publish decides what to do about one update, and does it.
func (p *Publisher) publish(ctx context.Context, dir string, repository config.Repository, item bundle.Fix, answers []triage.Answer, result *Result) error {
	existing, err := proposal.Find(ctx, p.GitHub, repository.Name, item.Plan)
	if err != nil {
		return err
	}
	result.show(existing)
	if reason := leaveAlone(item, existing.Status); reason != "" {
		result.Status, result.Reason = StatusSkipped, reason
		return nil
	}
	if item.Patch == "" { // the pull request is up to date, but its checks may have news
		result.Status = StatusUnchanged
		return p.tell(ctx, repository.Name, item, existing, result)
	}

	path, err := bundle.PatchPath(dir, item.Patch)
	if err != nil {
		return err
	}
	patch, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(patch)
	next := proposal.Record{To: item.Plan.To(), Plan: proposal.ID(item.Plan), Patch: hex.EncodeToString(digest[:])}
	isOpen := existing.Status == proposal.Open
	if isOpen && existing.Record.Patch == next.Patch && existing.Record.Plan == next.Plan {
		result.Status = StatusUnchanged
		return p.tell(ctx, repository.Name, item, existing, result)
	}

	commit, base, err := p.prepare(ctx, repository, path)
	if err != nil {
		return err
	}
	commit.Repository, commit.Message = repository.Name, commitMessage(item)
	next.Base = commit.Parent
	if isOpen {
		result.Status = StatusUpdated
		err := p.update(ctx, commit, item, answers, existing, next)
		if errors.Is(err, errEdited) {
			result.Status, result.Reason = StatusSkipped, err.Error()
			return nil
		}
		return err
	}
	created, err := p.open(ctx, commit, base, item, answers, next)
	if err != nil {
		return err
	}
	result.Status, result.URL, result.Closed = StatusCreated, created.URL, false
	return nil
}

// leaveAlone says why there is nothing to do for an update, or returns an empty
// text when there is.
func leaveAlone(item bundle.Fix, status proposal.Status) string {
	switch {
	case status == proposal.Edited:
		return errEdited.Error()
	case status == proposal.Declined:
		return "a pull request for this version was closed"
	case status == proposal.Merged:
		return "the workaround is in the project already"
	case item.Patch == "" && (item.Skipped == "" || status != proposal.Open):
		return item.Reason()
	}
	return ""
}

// prepare applies the patch to the current state of the base branch and
// collects the files to commit.
func (p *Publisher) prepare(ctx context.Context, repository config.Repository, patch string) (github.Commit, string, error) {
	work, err := os.MkdirTemp("", "mendwire-publish-")
	if err != nil {
		return github.Commit{}, "", err
	}
	defer os.RemoveAll(work)
	repo, err := gitx.Clone(ctx, p.Tools, p.CloneURL(repository.Name), repository.Branch, p.Token, filepath.Join(work, "repo"))
	if err != nil {
		return github.Commit{}, "", err
	}
	var commit github.Commit
	if commit.Parent, err = repo.Head(ctx); err != nil {
		return github.Commit{}, "", err
	}
	base, err := repo.Branch(ctx)
	if err != nil {
		return github.Commit{}, "", err
	}
	if err := repo.Apply(ctx, patch); err != nil {
		return github.Commit{}, "", fmt.Errorf("the project changed since the run, so the next run will try again: %w", err)
	}
	files, err := repo.Changed(ctx)
	if err != nil {
		return github.Commit{}, "", err
	}
	if touched := bundle.Protected(files); len(touched) > 0 {
		return github.Commit{}, "", fmt.Errorf("the change touches protected files: %s", strings.Join(touched, ", "))
	}
	if modes, err := repo.ModeChanges(ctx); err != nil {
		return github.Commit{}, "", err
	} else if len(modes) > 0 {
		return github.Commit{}, "", fmt.Errorf("the change alters file types or permissions: %s", strings.Join(modes, ", "))
	}

	if commit.Files, commit.Deleted, err = readFiles(repo.Dir, files); err != nil {
		return github.Commit{}, "", err
	}
	return commit, base, nil
}

// readFiles returns what the changed files hold now, and which ones are gone. It
// looks at the size first, because a small patch can make a huge file.
func readFiles(dir string, files []string) (contents map[string][]byte, deleted []string, err error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, nil, err
	}
	defer root.Close()
	contents = map[string][]byte{}
	var size int64
	for _, file := range files {
		if !utf8.ValidString(file) { // GitHub would store it under another name
			return nil, nil, fmt.Errorf("the file name %q is not UTF-8", file)
		}
		info, err := root.Stat(file)
		if errors.Is(err, fs.ErrNotExist) {
			deleted = append(deleted, file)
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		if size += info.Size(); size > maxCommitSize {
			return nil, nil, fmt.Errorf("the change is larger than %d MB", maxCommitSize>>20)
		}
		if contents[file], err = root.ReadFile(file); err != nil {
			return nil, nil, err
		}
	}
	return contents, deleted, nil
}

// open makes a new pull request.
func (p *Publisher) open(ctx context.Context, commit github.Commit, base string, item bundle.Fix, answers []triage.Answer, next proposal.Record) (github.PullRequest, error) {
	name, branch := commit.Repository, proposal.Branch(item.Plan)
	head, err := p.stage(ctx, commit, branch)
	if err != nil {
		return github.PullRequest{}, err
	}
	defer p.unstage(ctx, name, branch)
	err = p.GitHub.CreateBranch(ctx, name, branch, head)
	if httpx.HasStatus(err, http.StatusUnprocessableEntity) {
		// The branch of an earlier pull request that is closed or merged.
		err = p.GitHub.MoveBranch(ctx, name, branch, head)
	}
	if err != nil {
		return github.PullRequest{}, err
	}

	next.Head, next.Broken = head, broken(item.Tests)
	text, err := marker.Append(body(item, answers), next)
	if err != nil {
		return github.PullRequest{}, err
	}
	request := github.NewPullRequest{Title: title(item), Body: text, Head: branch, Base: base, Draft: item.Plan.Workaround || next.Broken}
	created, err := p.GitHub.CreatePullRequest(ctx, name, request)
	if request.Draft && httpx.HasStatus(err, http.StatusUnprocessableEntity) {
		request.Draft = false // drafts need a paid plan in private repositories
		created, err = p.GitHub.CreatePullRequest(ctx, name, request)
	}
	return created, err
}

// update puts a new version into an open pull request. The branch moves last.
// When a run stops before that, the record in the text says so, and the next run
// does everything again.
func (p *Publisher) update(ctx context.Context, commit github.Commit, item bundle.Fix, answers []triage.Answer, existing proposal.Proposal, next proposal.Record) error {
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
		return errEdited
	}

	next.Head = head
	next = follow(existing.Record, next, item, pull.Draft)
	text, err := marker.Append(body(item, answers), next)
	if err != nil {
		return err
	}
	if err := p.GitHub.UpdatePullRequest(ctx, name, pull.Number, title(item), text); err != nil {
		return err
	}
	if err := p.move(ctx, name, pull, existing.Record, next); err != nil || item.Checks == nil {
		return err
	}
	_, err = p.GitHub.CreateComment(ctx, name, pull.Number, repairedText(item))
	return err
}

// follow completes the record of a version that replaces the last one in an open
// pull request.
func follow(last, next proposal.Record, item bundle.Fix, draft bool) proposal.Record {
	next.Broken = broken(item.Tests) && (drafted(last) || !draft)
	if item.Checks != nil {
		next.Repairs = last.Repairs + 1
	}
	// If the update stops before the branch moves, the version before is still
	// there. But its text is gone, and it may have become a draft.
	last.Plan, last.Patch, last.Broken = "", "", last.Broken || next.Broken
	next.Last = &last
	return next
}

// move points the branch of a pull request at the new version, which the text
// describes already.
func (p *Publisher) move(ctx context.Context, repository string, pull github.PullRequest, last, next proposal.Record) error {
	hidden := next.Broken && !pull.Draft && p.setDraft(ctx, repository, pull, true) // so that nobody merges the new version
	err := p.GitHub.MoveBranch(ctx, repository, pull.Head.Ref, next.Head)
	if status, ok := errors.AsType[*httpx.StatusError](err); ok && status.Code < http.StatusInternalServerError {
		p.takeBack(ctx, repository, pull, hidden)
	}
	if err == nil && pull.Draft && drafted(last) && !next.Broken { // the checks start again, so this is a new chance
		p.setDraft(ctx, repository, pull, false)
	}
	return err
}

// takeBack makes a pull request what it was, after GitHub refused to move its
// branch.
func (p *Publisher) takeBack(ctx context.Context, repository string, pull github.PullRequest, hidden bool) {
	if err := p.GitHub.UpdatePullRequest(ctx, repository, pull.Number, pull.Title, pull.Body); err != nil {
		p.Log.Warn("could not put the text of a pull request back", "repository", repository, "pull request", pull.Number, "error", err)
	}
	if hidden {
		p.setDraft(ctx, repository, pull, false)
	}
}

// drafted reports whether Mendwire made a pull request a draft. One that a
// person made a draft stays one.
func drafted(record proposal.Record) bool { return record.Drafted || record.Broken }

// broken reports whether an update breaks tests that did not fail before.
func broken(tests bundle.Tests) bool {
	return tests.After == bundle.TestsFailed && tests.Before != bundle.TestsFailed
}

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
	if err := p.GitHub.DeleteBranch(context.WithoutCancel(ctx), repository, temporary(branch)); err != nil {
		p.Log.Warn("could not delete a temporary branch", "repository", repository, "branch", temporary(branch), "error", err)
	}
}

// temporary returns a name that no update has. A name such as "vercel-next"
// would be the branch of @vercel/next.
func temporary(branch string) string {
	return "mendwire/next/" + strings.TrimPrefix(branch, "mendwire/")
}
