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
	"regexp"
	"strings"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/fix"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/gitx"
	"github.com/yezz123/mendwire/internal/httpx"
	"github.com/yezz123/mendwire/internal/marker"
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
	Repository string `json:"repository"`
	Package    string `json:"package"`
	Ecosystem  string `json:"ecosystem"`
	Status     Status `json:"status"`
	URL        string `json:"url,omitempty"`
	Reason     string `json:"reason,omitempty"`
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

// Publish handles every update in the bundle. Problems with one update are
// recorded in its result and do not stop the others.
func (p *Publisher) Publish(ctx context.Context, dir string, results bundle.Bundle) ([]Result, error) {
	if p.Config.Mode != config.ModePullRequest {
		return nil, nil
	}
	// The configuration comes from the repository's own checkout. The bundle
	// comes from a job that ran other people's code, so it cannot add targets.
	allowed := map[string]config.Repository{}
	for _, repository := range p.Config.Repositories {
		allowed[repository.Name] = repository
	}
	var all []Result
	for _, repository := range results.Repositories {
		configured, ok := allowed[repository.Name]
		if !ok {
			return all, fmt.Errorf("the bundle contains %s, which is not in the configuration", repository.Name)
		}
		ready := 0
		for _, item := range repository.Fixes {
			if item.Patch != "" {
				ready++
			}
			result := Result{Repository: repository.Name, Package: item.Plan.Name, Ecosystem: item.Plan.Ecosystem}
			if ready > p.Config.Limits.PullRequests {
				result.Status, result.Reason = StatusSkipped, "over the limit for one run"
			} else if err := p.publish(ctx, dir, configured, item, &result); err != nil {
				result.Status, result.Reason = StatusFailed, err.Error()
			}
			if err := ctx.Err(); err != nil {
				return all, err
			}
			p.Log.Info("published", "repository", result.Repository, "package", result.Package,
				"status", result.Status, "url", result.URL, "reason", result.Reason)
			all = append(all, result)
		}
	}
	return all, nil
}

func (p *Publisher) publish(ctx context.Context, dir string, repository config.Repository, item bundle.Fix, result *Result) error {
	if item.Patch == "" {
		result.Status, result.Reason = StatusSkipped, nothingToPropose(item)
		return nil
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
	next := record{To: item.Plan.To(), Patch: hex.EncodeToString(digest[:])}

	name := repository.Name
	branch := BranchName(item.Plan)
	earlier, err := p.GitHub.PullRequests(ctx, name, branch)
	if err != nil {
		return err
	}
	var current *github.PullRequest
	if len(earlier) > 0 {
		latest := earlier[0]
		var previous record
		known := marker.Read(latest.Body, &previous)
		result.URL = latest.URL
		switch {
		case latest.State == "open" && (!known || previous.Head != latest.Head.SHA):
			result.Status, result.Reason = StatusSkipped, "someone else has worked on this pull request"
			return nil
		case latest.State == "open" && previous.Patch == next.Patch:
			result.Status = StatusUnchanged
			return nil
		case latest.State == "open":
			current = &latest
		case latest.MergedAt == nil && known && previous.To == next.To:
			result.Status, result.Reason = StatusSkipped, "a pull request for this version was closed"
			return nil
		}
	}

	commit, base, err := p.prepare(ctx, repository, path)
	if err != nil {
		return err
	}
	commit.Repository, commit.Message = name, commitMessage(item)
	if next.Head, err = p.push(ctx, commit, branch, current != nil); err != nil {
		return err
	}
	text, err := marker.Append(body(item), next)
	if err != nil {
		return err
	}
	if current != nil {
		result.Status = StatusUpdated
		return p.GitHub.UpdatePullRequest(ctx, name, current.Number, title(item), text)
	}
	request := github.NewPullRequest{
		Title: title(item), Body: text, Head: branch, Base: base,
		Draft: item.Tests.After == bundle.TestsFailed && item.Tests.Before != bundle.TestsFailed,
	}
	created, err := p.GitHub.CreatePullRequest(ctx, name, request)
	if request.Draft && httpx.HasStatus(err, http.StatusUnprocessableEntity) {
		request.Draft = false // drafts need a paid plan in private repositories
		created, err = p.GitHub.CreatePullRequest(ctx, name, request)
	}
	if err != nil {
		return err
	}
	result.Status, result.URL = StatusCreated, created.URL
	return nil
}

func nothingToPropose(item bundle.Fix) string {
	reason, _, _ := strings.Cut(item.Outcome.Detail, "\n")
	if reason == "" {
		reason = "the update did not resolve the vulnerabilities"
	}
	return reason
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
	commit := github.Commit{Files: map[string][]byte{}}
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

	root, err := os.OpenRoot(repo.Dir)
	if err != nil {
		return github.Commit{}, "", err
	}
	defer root.Close()
	size := 0
	for _, file := range files {
		data, err := root.ReadFile(file)
		if errors.Is(err, fs.ErrNotExist) {
			commit.Deleted = append(commit.Deleted, file)
			continue
		}
		if err != nil {
			return github.Commit{}, "", err
		}
		commit.Files[file] = data
		size += len(data)
	}
	if size > maxCommitSize {
		return github.Commit{}, "", fmt.Errorf("the change is larger than %d MB", maxCommitSize>>20)
	}
	return commit, base, nil
}

// push creates the commit on a temporary branch and then points the pull
// request's branch at it. Resetting that branch first would make GitHub close
// the pull request.
func (p *Publisher) push(ctx context.Context, commit github.Commit, branch string, exists bool) (id string, err error) {
	temporary := branch + "-next"
	name := commit.Repository
	if err := p.GitHub.CreateBranch(ctx, name, temporary, commit.Parent); err != nil {
		if !httpx.HasStatus(err, http.StatusUnprocessableEntity) {
			return "", fmt.Errorf("create branch: %w", err)
		}
		// Left behind by an interrupted run.
		if err := p.GitHub.MoveBranch(ctx, name, temporary, commit.Parent); err != nil {
			return "", fmt.Errorf("reset branch: %w", err)
		}
	}
	defer func() {
		if cleanup := p.GitHub.DeleteBranch(context.WithoutCancel(ctx), name, temporary); cleanup != nil {
			p.Log.Warn("could not delete a temporary branch", "repository", name, "branch", temporary, "error", cleanup)
		}
	}()
	commit.Branch = temporary
	if id, err = p.GitHub.CreateCommit(ctx, commit); err != nil {
		return "", err
	}
	if !exists {
		err = p.GitHub.CreateBranch(ctx, name, branch, id)
		if err == nil || !httpx.HasStatus(err, http.StatusUnprocessableEntity) {
			return id, err
		}
		// The branch of an earlier pull request that is closed or merged.
	}
	return id, p.GitHub.MoveBranch(ctx, name, branch, id)
}

var unsafeInBranch = regexp.MustCompile(`[^a-z0-9._-]+`)

// BranchName returns the branch for an update. It does not depend on the
// version, so a newer fix updates the open pull request.
func BranchName(plan fix.Plan) string {
	clean := func(text string) string {
		text = strings.Trim(unsafeInBranch.ReplaceAllString(strings.ToLower(text), "-"), "-.")
		return strings.ReplaceAll(text, "..", "-")
	}
	return "mendwire/" + clean(plan.Ecosystem) + "/" + clean(plan.Name)
}
