package publish

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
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
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/proposal"
	"github.com/yezz123/mendwire/internal/scanner"
	"github.com/yezz123/mendwire/internal/workflow"
)

// workflowBranch holds the repairs of all workflows of a repository.
const workflowBranch = "mendwire/workflows"

// workflowRecord is what Mendwire remembers in the text of the pull request with
// these repairs.
type workflowRecord struct {
	// Head is the last commit Mendwire made, and Last the one before. The text
	// changes first, so an update that stops leaves the branch at Last.
	Head string `json:"head"`
	Last string `json:"last,omitempty"`
	// Changes identifies the files before and after the repairs.
	Changes string `json:"changes"`
	// Repairs counts the repairs of each kind in each file, so that Mendwire asks
	// only once for the same thing.
	Repairs map[string]int `json:"repairs"`
	// Plain says that the repository has no drafts.
	Plain bool      `json:"plain,omitempty"`
	Run   time.Time `json:"run,omitzero"`
}

// repaired is a repair and its place.
type repaired struct {
	workflow.Repair
	File string
}

// Repair opens or updates one pull request for each repository whose workflows
// can be repaired. It is the only way for a workflow into a pull request, and the
// central configuration has to allow it. The bundle only names the problems.
// Publish still refuses every change to a workflow.
func (p *Publisher) Repair(ctx context.Context, results bundle.Bundle) ([]Result, error) {
	if !p.Config.RepairsWorkflows() {
		return nil, nil
	}
	var all []Result
	for _, repository := range results.Repositories {
		configured, known := p.Config.Repository(repository.Name)
		if !known {
			return all, fmt.Errorf("the bundle contains %s, which is not in the configuration", repository.Name)
		}
		if len(repository.Workflows.Changes) == 0 {
			continue
		}
		result := Result{Repository: repository.Name, Package: "workflows", Workflows: true}
		if err := p.repair(ctx, results.StartedAt, configured, repository.Workflows.Changes, &result); err != nil {
			result.Status, result.Reason = StatusFailed, err.Error()
		}
		if err := ctx.Err(); err != nil {
			return all, err
		}
		p.Log.Info("published", "repository", result.Repository, "package", result.Package,
			"status", result.Status, "url", result.URL, "reason", result.Reason)
		all = append(all, result)
	}
	return all, nil
}

// repair decides what to do about the workflows of one repository, and does it.
func (p *Publisher) repair(ctx context.Context, started time.Time, repository config.Repository, changes []bundle.WorkflowChange, result *Result) error {
	pulls, err := p.GitHub.PullRequests(ctx, repository.Name, workflowBranch)
	if err != nil {
		return err
	}
	var pull github.PullRequest // the last one, unless it is merged
	var last workflowRecord
	readable := false
	if len(pulls) > 0 && pulls[0].MergedAt == nil {
		pull = pulls[0]
		if readable = marker.Read(pull.Body, &last); !readable {
			last = workflowRecord{}
		}
		result.URL, result.Closed = pull.URL, pull.State != "open"
	}
	changes = slices.DeleteFunc(slices.Clone(changes), func(change bundle.WorkflowChange) bool { return !p.wants(repository, change) })
	if len(changes) == 0 {
		result.Status, result.Reason = StatusSkipped, "the configuration has changed since the run, and now leaves these problems out"
		return nil
	}
	next := workflowRecord{Changes: digest(changes), Run: started, Plain: last.Plain}
	isOpen := pull.State == "open"
	switch {
	case isOpen && !last.made(pull.Head.SHA):
		result.Status, result.Reason = StatusSkipped, proposal.Edited.Settled()
		return nil
	case last.Run.After(started) && last.Run.Before(time.Now()): // else its clock was wrong
		result.Status, result.Reason = StatusSkipped, "a newer run has already changed the pull request"
		return nil
	case isOpen && last.Changes == next.Changes && last.Head == pull.Head.SHA:
		result.Status = StatusUnchanged
		return nil
	}

	commit, base, done, err := p.repairs(ctx, repository, changes)
	if err != nil {
		return err
	}
	next.Repairs = countRepairs(done)
	if result.Closed && (!readable || !next.hasNew(last)) {
		result.Status, result.Reason = StatusSkipped, "a pull request with these repairs was closed"
		return nil
	}
	var there string // the branch of an earlier pull request
	if !isOpen {
		if there, err = p.GitHub.BranchHead(ctx, repository.Name, workflowBranch); err != nil {
			return err
		}
		if merged := len(pulls) > 0 && pulls[0].MergedAt != nil && pulls[0].Head.SHA == there; there != "" && !merged && !last.made(there) {
			result.Status, result.Reason = StatusSkipped, "the branch "+workflowBranch+" has commits that are not from Mendwire, so delete it to get these repairs"
			return nil
		}
	}
	head, err := p.stage(ctx, commit, workflowBranch)
	if err != nil {
		return fmt.Errorf("%w (the key also needs GitHub's permission to change workflows, see docs/setup.md)", err)
	}
	defer p.unstage(ctx, repository.Name, workflowBranch)
	next.Head = head
	title := repairTitle(done)
	if !isOpen {
		text, err := describeRepairs(repository.Name, commit.Parent, done, next)
		if err != nil {
			return err
		}
		created, err := p.create(ctx, repository.Name, head, github.NewPullRequest{Title: title, Body: text, Head: workflowBranch, Base: base, Draft: true})
		if err != nil {
			if status, ok := errors.AsType[*httpx.StatusError](err); ok && status.Code < http.StatusInternalServerError && there == "" {
				p.drop(ctx, repository.Name, workflowBranch) // the next run would not know whose it is
			}
			return err
		}
		result.Status, result.URL, result.Closed = StatusCreated, created.URL, false
		if created.Draft {
			return nil
		}
		next.Plain = true
		if text, err = describeRepairs(repository.Name, commit.Parent, done, next); err != nil {
			return err
		}
		return p.GitHub.UpdatePullRequest(ctx, repository.Name, created.Number, title, text)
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
	text, err := describeRepairs(repository.Name, commit.Parent, done, next)
	if err != nil {
		return err
	}
	// Somebody may have read the version before, but not this one.
	if !current.Draft && !p.setDraft(ctx, repository.Name, current, true) && !last.Plain {
		return errors.New("GitHub did not make the pull request a draft again, so it keeps the version before")
	}
	if err := p.GitHub.UpdatePullRequest(ctx, repository.Name, current.Number, title, text); err != nil {
		return err
	}
	if err := p.GitHub.MoveBranch(ctx, repository.Name, workflowBranch, head); err != nil {
		return err
	}
	result.Status = StatusUpdated
	return nil
}

// wants reports whether the configuration still asks for all repairs of a file. It
// can have changed since the run.
func (p *Publisher) wants(repository config.Repository, change bundle.WorkflowChange) bool {
	var found scanner.Weaknesses
	for _, problem := range change.Problems {
		found.Found = append(found.Found, model.Weakness{Tool: scanner.Zizmor, Rule: problem.Rule, File: change.File, Line: problem.Line})
	}
	found.Exclude(p.Config.Reading(repository).Exclude)
	found.Accept(p.Config.IgnoredIn(repository.Name), time.Now())
	return len(found.Found) == len(change.Problems)
}

// repairs makes the repairs in a fresh checkout. The bundle has to agree with
// all of it: which file had which text, which problems are solved, and what the
// file is afterwards.
func (p *Publisher) repairs(ctx context.Context, repository config.Repository, changes []bundle.WorkflowChange) (commit github.Commit, base string, done []repaired, err error) {
	work, err := os.MkdirTemp("", "mendwire-publish-")
	if err != nil {
		return commit, "", nil, err
	}
	defer os.RemoveAll(work)
	repo, err := gitx.Clone(ctx, p.Runner, p.CloneURL(repository.Name), repository.Branch, p.Token, filepath.Join(work, "repo"))
	if err != nil {
		return commit, "", nil, err
	}
	commit.Repository = repository.Name
	if commit.Parent, err = repo.Head(ctx); err != nil {
		return commit, "", nil, err
	}
	if base, err = repo.Branch(ctx); err != nil {
		return commit, "", nil, err
	}
	tags := &workflow.Tags{List: func(ctx context.Context, action string) (map[string]string, error) {
		token := ""
		if workflow.SameOwner(repository.Name, action) {
			token = p.Token
		}
		return gitx.RemoteRefs(ctx, p.Runner, p.CloneURL(action), token)
	}}
	var wanted []string
	for _, change := range changes {
		made, err := repairFile(ctx, repo.Dir, change, tags)
		if err != nil {
			return commit, "", nil, fmt.Errorf("%s: %w", change.File, err)
		}
		done = append(done, made...)
		wanted = append(wanted, change.File)
	}
	if err := onlyThese(ctx, repo, wanted); err != nil {
		return commit, "", nil, err
	}
	commit.Message = repairMessage(done)
	commit.Files, commit.Deleted, err = repo.Contents(ctx, maxCommitSize)
	return commit, base, done, err
}

// repairFile makes the repairs of one workflow, if they are the same ones that
// the run has checked.
func repairFile(ctx context.Context, dir string, change bundle.WorkflowChange, tags *workflow.Tags) ([]repaired, error) {
	content, err := workflow.Read(dir, change.File)
	if err != nil {
		return nil, err
	}
	if workflow.Sum(content) != change.Before {
		return nil, errors.New("the project changed since the run, so the next run will try again")
	}
	fixed, err := workflow.Fix(ctx, content, change.Problems, tags)
	switch {
	case err != nil:
		return nil, err
	case len(fixed.Left) > 0:
		return nil, fmt.Errorf("line %d can no longer be repaired: %s", fixed.Left[0].Line, fixed.Left[0].Reason)
	case workflow.Sum(fixed.Content) != change.After:
		return nil, errors.New("the repair is not the one that the run has checked, for example because the tag of an action has moved, so the next run will try again")
	}
	var done []repaired
	for _, repair := range fixed.Done {
		done = append(done, repaired{repair, change.File})
	}
	return done, workflow.Write(dir, change.File, fixed.Content)
}

// onlyThese makes sure that a checkout differs in certain workflows, and in
// nothing else.
func onlyThese(ctx context.Context, repo *gitx.Repo, workflows []string) error {
	files, err := repo.Changed(ctx)
	if err != nil {
		return err
	}
	slices.Sort(files)
	slices.Sort(workflows)
	if !slices.Equal(files, workflows) || slices.ContainsFunc(files, func(name string) bool { return !workflow.IsFile(name) }) {
		return fmt.Errorf("the repair changes other files than it should: %s", strings.Join(files, ", "))
	}
	modes, err := repo.ModeChanges(ctx)
	if err == nil && len(modes) > 0 {
		err = fmt.Errorf("the repair alters file types or permissions: %s", strings.Join(modes, ", "))
	}
	return err
}

// made reports whether a commit is one of Mendwire's.
func (r workflowRecord) made(commit string) bool {
	return commit != "" && (r.Head == commit || r.Last == commit)
}

// hasNew reports whether there is a repair that another pull request did not have.
func (r workflowRecord) hasNew(other workflowRecord) bool {
	for name := range maps.Keys(r.Repairs) {
		if r.Repairs[name] > other.Repairs[name] {
			return true
		}
	}
	return false
}

// countRepairs leaves out the lines, which every edit above them changes.
func countRepairs(done []repaired) map[string]int {
	count := map[string]int{}
	for _, repair := range done {
		count[short(repair.Rule, repair.File, repair.Action)]++
	}
	return count
}

func digest(changes []bundle.WorkflowChange) string {
	var parts []string
	for _, change := range changes {
		parts = append(parts, change.File, change.Before, change.After)
	}
	return short(parts...)
}

func short(parts ...string) string {
	sum := sha256.Sum256(fmt.Appendf(nil, "%q", parts))
	return hex.EncodeToString(sum[:8])
}
