package publish

import (
	"context"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/marker"
	"github.com/yezz123/mendwire/internal/proposal"
)

// tell writes under an open pull request that the project's own checks fail, or
// that they pass again. It does so once for each commit.
func (p *Publisher) tell(ctx context.Context, repository string, item bundle.Fix, existing proposal.Proposal, result *Result) error {
	record, pull := existing.Record, existing.PullRequest
	told := record.Told == record.Head
	result.ChecksFail = told
	if item.Checks != nil && item.Checks.Commit == record.Head { // else there is no news, or the pull request has changed since
		result.ChecksFail = len(item.Checks.Failed) > 0
	}
	if result.ChecksFail == told {
		return p.ready(ctx, repository, pull, record) // which an earlier run may not have finished
	}
	comment := "This project's own checks pass now.\n"
	record.Told = ""
	if result.ChecksFail {
		if !pull.Draft {
			// First the record: if the run stops after the change, the next one
			// still knows whose draft it is.
			record.Drafted = true
			if err := p.save(ctx, repository, pull, record); err != nil {
				return err
			}
			record.Drafted = p.setDraft(ctx, repository, pull, true)
		}
		record.Told = record.Head
		comment = failingText(item, record.Repairs, record.Drafted)
	}
	// First the comment: without it, the record would say that people know.
	if _, err := p.GitHub.CreateComment(ctx, repository, pull.Number, comment); err != nil {
		return err
	}
	if err := p.save(ctx, repository, pull, record); err != nil {
		return err
	}
	return p.ready(ctx, repository, pull, record)
}

// ready ends a draft that Mendwire made because of failing checks, unless they
// still fail. The record names it until that has worked, so a later run can try
// again.
func (p *Publisher) ready(ctx context.Context, repository string, pull github.PullRequest, record proposal.Record) error {
	if !record.Drafted || record.Told == record.Head || pull.Draft && !p.setDraft(ctx, repository, pull, false) {
		return nil
	}
	record.Drafted = false
	return p.save(ctx, repository, pull, record)
}

// save writes a new record into the text of a pull request.
func (p *Publisher) save(ctx context.Context, repository string, pull github.PullRequest, record proposal.Record) error {
	text, err := marker.Append(marker.Strip(pull.Body), record)
	if err != nil {
		return err
	}
	return p.GitHub.UpdatePullRequest(ctx, repository, pull.Number, pull.Title, text)
}

// setDraft reports whether it worked. Free private repositories have no drafts.
func (p *Publisher) setDraft(ctx context.Context, repository string, pull github.PullRequest, draft bool) bool {
	if err := p.GitHub.SetDraft(ctx, pull, draft); err != nil {
		p.Log.Warn("could not change whether a pull request is a draft", "repository", repository, "pull_request", pull.Number, "error", err)
		return false
	}
	return true
}
