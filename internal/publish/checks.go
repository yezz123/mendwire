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
	result.ChecksFail = record.Told == record.Head
	if item.Checks == nil || item.Checks.Commit != record.Head {
		return nil // no news, or the pull request has changed since
	}
	result.ChecksFail = len(item.Checks.Failed) > 0
	if result.ChecksFail == (record.Told == record.Head) {
		return nil
	}
	comment := "This project's own checks pass now.\n"
	if result.ChecksFail {
		record.Told = record.Head
		if !pull.Draft {
			record.Drafted = p.setDraft(ctx, repository, pull, true)
		}
		comment = failingText(item, record.Repairs, pull.Draft || record.Drafted)
	} else {
		if record.Drafted {
			p.setDraft(ctx, repository, pull, false)
		}
		record.Told, record.Drafted = "", false
	}
	// First the comment: without it, the record would say that people know.
	if _, err := p.GitHub.CreateComment(ctx, repository, pull.Number, comment); err != nil {
		return err
	}
	text, err := marker.Append(marker.Strip(pull.Body), record)
	if err != nil {
		return err
	}
	return p.GitHub.UpdatePullRequest(ctx, repository, pull.Number, pull.Title, text)
}

// setDraft reports whether it worked. Free private repositories have no drafts.
func (p *Publisher) setDraft(ctx context.Context, repository string, pull github.PullRequest, draft bool) bool {
	if err := p.GitHub.SetDraft(ctx, pull, draft); err != nil {
		p.Log.Warn("could not change whether a pull request is a draft", "repository", repository, "pull request", pull.Number, "error", err)
		return false
	}
	return true
}
