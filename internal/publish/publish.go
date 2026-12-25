// Package publish turns a bundle into pull requests. It holds the write token,
// so it runs no project code: it applies patches, checks what they change, and
// commits through GitHub's API.
package publish

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/proposal"
	"github.com/yezz123/mendwire/internal/triage"
)

// Publisher opens and updates pull requests.
type Publisher struct {
	GitHub   *github.Client
	Config   config.Config
	Runner   execx.Runner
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
	// Workflows says that this is about the workflows of the repository, and not
	// about a package.
	Workflows bool
	// Secrets says that this is about revoked secrets in the code, and not about a
	// package. In a public repository, Change then says what to write.
	Secrets bool
	// Code is set for a repair of the project's own code, which is not about a package
	// either. In a public repository, Change then holds the repair.
	Code *bundle.CodeRepair
	// Closed says that nobody has to review the last pull request any more: a
	// person closed it, or it is merged and there is a newer fix.
	Closed bool
	// Open is the record of an open pull request, unless a person has changed it
	// and nobody can tell what it fixes.
	Open *proposal.Record
	// Workaround is the vulnerability that a temporary change is for. An update
	// has none.
	Workaround string
	// Change is the text of a workaround or a repair that got no pull request.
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
	r.Open, r.ChecksFail = nil, false
	if last.Status == proposal.Open {
		r.Open, r.ChecksFail = &last.Record, last.Record.Told == last.Record.Head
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

// origin is the run that updates come from.
type origin struct {
	dir     string // with its patches
	started time.Time
}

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
		made, err := p.updates(ctx, origin{dir, results.StartedAt}, configured, repository)
		all = append(all, made...)
		if err != nil {
			return all, err
		}
	}
	return all, nil
}

// updates handles one repository, up to the limit of pull requests.
func (p *Publisher) updates(ctx context.Context, from origin, configured config.Repository, found bundle.Repository) ([]Result, error) {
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
			err = p.hide(from.dir, item.Patch, "workaround", &result)
		default:
			err = p.publish(ctx, from, configured, item, answers, &result)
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

// hide keeps a change out of a public repository, such as a workaround, and says
// where it is. The tracking issue shows it, if there is one and it has room.
func (p *Publisher) hide(dir, name, what string, result *Result) error {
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
		result.Reason = "the repository is public, so the " + what + " is only in the results of the run"
	case len(patch) > maxChange:
		result.Reason = "the repository is public, and the " + what + " is too long for the tracking issue, so it is only in the results of the run"
	default:
		result.Reason = "the repository is public, so the " + what + " is only in the tracking issue"
		result.Change = strings.ToValidUTF8(string(patch), "")
	}
	return nil
}

// publish decides what to do about one update, and does it.
func (p *Publisher) publish(ctx context.Context, from origin, repository config.Repository, item bundle.Fix, answers []triage.Answer, result *Result) error {
	existing, err := proposal.Find(ctx, p.GitHub, repository.Name, item.Plan)
	if err != nil {
		return err
	}
	result.show(existing)
	if last := existing.Record.Run; last.After(from.started) && last.Before(time.Now()) { // else its clock was wrong
		result.Status, result.Reason = StatusSkipped, "a newer run has already changed the pull request"
		return nil
	}
	next := proposal.Next(item)
	existing.Record.Run, next.Run = from.started, from.started
	if item.Review != nil {
		return p.answer(ctx, from, repository, item, existing, result)
	}
	if reason := leaveAlone(item, existing, next); reason != "" {
		result.Status, result.Reason = StatusSkipped, reason
		return nil
	}
	if item.Patch == "" { // the pull request is up to date, but its checks may have news
		result.Status = StatusUnchanged
		return p.tell(ctx, repository.Name, item, existing, result)
	}
	if err := checkWords(item); err != nil {
		return err
	}

	path, err := bundle.PatchPath(from.dir, item.Patch)
	if err != nil {
		return err
	}
	patch, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(patch)
	next.Patch = hex.EncodeToString(digest[:])
	isOpen := existing.Status == proposal.Open
	if isOpen && existing.Record.Patch == next.Patch && existing.Record.Plan == next.Plan && !existing.Behind(next) {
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
		return p.update(ctx, commit, item, answers, existing, next, result)
	}
	return p.open(ctx, commit, base, item, answers, next, result)
}

// leaveAlone says why there is nothing to do for an update, or returns an empty
// text when there is.
func leaveAlone(item bundle.Fix, existing proposal.Proposal, next proposal.Record) string {
	reason := existing.Status.Settled()
	switch {
	case item.Patch != "" && existing.Behind(next):
		return ""
	case reason == "" && item.Patch == "" && (item.Skipped == "" || existing.Status != proposal.Open):
		return item.Reason()
	}
	return reason
}
