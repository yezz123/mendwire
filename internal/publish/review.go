package publish

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/gitx"
	"github.com/yezz123/mendwire/internal/httpx"
	"github.com/yezz123/mendwire/internal/proposal"
	"github.com/yezz123/mendwire/internal/report"
)

// answer brings the work of the agent to the people who asked for it in an open pull
// request: a new commit on top of it, or only a comment. The run says what they asked
// for, but it has executed code of the project. So this reads their wishes again, and
// does nothing without one.
func (p *Publisher) answer(ctx context.Context, from origin, repository config.Repository, item bundle.Fix, existing proposal.Proposal, result *Result) error {
	name, review, record := repository.Name, item.Review, existing.Record
	skip := func(reason string) error {
		result.Status, result.Reason = StatusSkipped, reason
		return nil
	}
	switch {
	case !p.Config.AnswersReviews():
		return skip("the agent does not answer reviews here")
	case existing.Status != proposal.Open && existing.Status != proposal.Edited || record.Head == "":
		return skip("no open pull request of Mendwire is waiting for this answer")
	case record.Rounds >= p.Config.Agent.ReviewRounds:
		return skip("the agent has answered often enough, so a person has to do the rest")
	}
	asks, err := proposal.Asks(ctx, p.GitHub, name, existing.PullRequest.Number, record)
	asks = slices.DeleteFunc(asks, func(ask proposal.Ask) bool { return !slices.Contains(review.Asks, ask.ID) })
	if len(asks) == 0 {
		if err != nil {
			return err
		}
		return skip("nobody who may change the code asks for this")
	}
	var commit github.Commit
	if review.Patch != "" {
		if err := checkWords(item); err != nil {
			return err
		}
		if commit, err = p.onTop(ctx, repository, from.dir, review); err != nil {
			return err
		}
		commit.Message = reviewMessage(item)
	}

	// All this took a while, so look again.
	pull, err := p.GitHub.PullRequest(ctx, name, existing.PullRequest.Number)
	if err != nil {
		return err
	}
	if pull.State != "open" || pull.Head.SHA != review.Commit {
		return skip("the pull request has changed since the run, so the next one looks at it again")
	}
	next := record
	next.Rounds++
	for _, ask := range asks {
		next.Answered = append(slices.Clip(next.Answered), ask.ID)
	}
	text := p.answerText(item, asks, next.Rounds)
	if review.Patch == "" {
		return p.onlyAnswer(ctx, name, pull, next, text, existing.Status, result)
	}
	if existing.Status == proposal.Edited {
		return p.addToEdited(ctx, commit, pull, next, text, result)
	}
	digest, err := patchDigest(from.dir, review.Patch)
	if err != nil {
		return err
	}
	next.Patch = digest // another one than that of the update alone, which can then replace it
	return p.addToOpen(ctx, commit, pull, record, next, item, text, result)
}

// onTop applies the agent's change to the version of the pull request that it was made
// for, and collects the files to commit.
func (p *Publisher) onTop(ctx context.Context, repository config.Repository, dir string, review *bundle.Review) (github.Commit, error) {
	path, err := bundle.PatchPath(dir, review.Patch)
	if err != nil {
		return github.Commit{}, err
	}
	work, err := os.MkdirTemp("", "mendwire-publish-")
	if err != nil {
		return github.Commit{}, err
	}
	defer os.RemoveAll(work)
	repo, err := gitx.CloneAt(ctx, p.Runner, p.CloneURL(repository.Name), review.Commit, p.Token, filepath.Join(work, "repo"))
	if err != nil {
		return github.Commit{}, err
	}
	commit, err := collect(ctx, repo, path)
	commit.Repository = repository.Name
	return commit, err
}

func patchDigest(dir, name string) (string, error) {
	path, err := bundle.PatchPath(dir, name)
	if err != nil {
		return "", err
	}
	patch, err := os.ReadFile(path)
	digest := sha256.Sum256(patch)
	return hex.EncodeToString(digest[:]), err
}

// onlyAnswer writes the comment first: without it, the record would say that people
// have an answer.
func (p *Publisher) onlyAnswer(ctx context.Context, repository string, pull github.PullRequest, next proposal.Record, text string, status proposal.Status, result *Result) error {
	if _, err := p.GitHub.CreateComment(ctx, repository, pull.Number, text); err != nil {
		return err
	}
	if err := p.save(ctx, repository, pull, next); err != nil {
		return err
	}
	result.Status, result.Reason = StatusUnchanged, "the agent answered a review without a change"
	if status == proposal.Open {
		result.Open = &next
	}
	return nil
}

// addToEdited puts a commit on a branch that somebody else has worked on. The record
// keeps its last commit, so the pull request still belongs to that person.
func (p *Publisher) addToEdited(ctx context.Context, commit github.Commit, pull github.PullRequest, next proposal.Record, text string, result *Result) error {
	head, err := p.stage(ctx, commit, pull.Head.Ref)
	if err != nil {
		return err
	}
	defer p.unstage(ctx, commit.Repository, pull.Head.Ref)
	if err := p.GitHub.AdvanceBranch(ctx, commit.Repository, pull.Head.Ref, head); err != nil {
		return tooLate(err, result)
	}
	if _, err := p.GitHub.CreateComment(ctx, commit.Repository, pull.Number, text); err != nil {
		return err
	}
	result.Status, result.Reason = StatusUpdated, "the agent answered a review"
	return p.save(ctx, commit.Repository, pull, next)
}

// addToOpen puts a commit on a branch of Mendwire. As in update, the record comes
// before the branch, so that a later run never takes the commit for one of a person.
func (p *Publisher) addToOpen(ctx context.Context, commit github.Commit, pull github.PullRequest, last, next proposal.Record, item bundle.Fix, text string, result *Result) error {
	head, err := p.stage(ctx, commit, pull.Head.Ref)
	if err != nil {
		return err
	}
	defer p.unstage(ctx, commit.Repository, pull.Head.Ref)

	next.Head, next.Told = head, ""
	next.Broken = last.Broken && item.Tests.After != bundle.TestsPassed
	next.Drafted = pull.Draft && drafted(last) && !next.Broken // until it is ready again
	last.Files, last.Last = nil, nil
	next.Last = &last
	if err := p.save(ctx, commit.Repository, pull, next); err != nil {
		return err
	}
	if err := p.GitHub.AdvanceBranch(ctx, commit.Repository, pull.Head.Ref, head); err != nil {
		if refused(err) { // else the branch can have moved
			p.takeBack(ctx, commit.Repository, pull, false)
		}
		return tooLate(err, result)
	}
	next.Last = nil
	result.Status, result.Reason, result.Open, result.ChecksFail = StatusUpdated, "the agent answered a review", &next, false // the checks start again
	if _, err := p.GitHub.CreateComment(ctx, commit.Repository, pull.Number, text); err != nil {
		return err
	}
	return p.ready(ctx, commit.Repository, pull, next)
}

// tooLate explains the error of a branch that could not move. GitHub refuses a commit
// that is not on top of the last one, so most likely somebody has just pushed.
func tooLate(err error, result *Result) error {
	if !httpx.HasStatus(err, http.StatusUnprocessableEntity) {
		return err
	}
	result.Status, result.Reason = StatusSkipped, "somebody has just pushed to the pull request, so the next run looks at it again"
	return nil
}

func reviewMessage(item bundle.Fix) string {
	if item.Plan.Workaround {
		return fmt.Sprintf("Change the workaround for %s in %s after a review\n", item.Plan.Findings[0].Advisory.ID, item.Plan.Name)
	}
	return fmt.Sprintf("Change the update of %s after a review\n", item.Plan.Name)
}

// reviewAnswer starts every answer, so that nobody takes one for the words of a person.
const reviewAnswer = "An agent worked on what people asked for here:"

// answerText is the answer below a pull request. What the agent and the run say about
// it is outside text.
func (p *Publisher) answerText(item bundle.Fix, asks []proposal.Ask, round int) string {
	var out strings.Builder
	var links []string
	for i, ask := range asks {
		links = append(links, report.Link(fmt.Sprintf("%s %d", kindOf(ask), i+1), ask.URL))
	}
	fmt.Fprintf(&out, "%s %s.\n\n", reviewAnswer, strings.Join(links, ", "))
	review := item.Review
	switch {
	case review.Problem != "":
		fmt.Fprintf(&out, "**It changed nothing.** Its change was thrown away: %s.\n", report.EscapeLinks(review.Problem))
	case review.Patch == "":
		out.WriteString("**It changed nothing.** This is its answer:\n")
	default:
		fmt.Fprintf(&out, "**It added a commit.** %s Nobody has reviewed the commit yet.\n", commitTests(item.Tests))
	}
	if review.Answer != "" && review.Problem == "" {
		fmt.Fprintf(&out, "\n> %s\n", report.EscapeLinks(review.Answer))
	}
	if slices.ContainsFunc(asks, func(ask proposal.Ask) bool { return ask.Cut }) {
		out.WriteString("\nSome of the text was too long, so the agent has read only a part of it.\n")
	}
	if most := p.Config.Agent.ReviewRounds; round < most {
		fmt.Fprintf(&out, "\nThis was round %d of %d. To ask for more, request changes in a new review, or begin a new comment with `%s`.\n", round, most, proposal.ChangeCommand)
	} else {
		fmt.Fprintf(&out, "\nThis was round %d of %d, so the agent stops here. A person has to do the rest: push to the branch, and Mendwire leaves it to you.\n", round, most)
	}
	return out.String()
}

// commitTests says what the tests show about one more commit.
func commitTests(tests bundle.Tests) string {
	switch {
	case tests.After == bundle.TestsPassed && tests.Before == bundle.TestsFailed:
		return "The tests pass now. They failed without it."
	case tests.After == bundle.TestsPassed:
		return "The tests pass."
	case tests.After == bundle.TestsFailed && tests.Before == bundle.TestsFailed:
		return "**The tests fail, but they also fail without it.**"
	case tests.After == bundle.TestsFailed:
		return "**The tests fail with it.**"
	default:
		return "**No tests were run.** Mendwire has no test command for this repository."
	}
}

func kindOf(ask proposal.Ask) string {
	if strings.HasPrefix(ask.ID, "review-") {
		return "review"
	}
	return "comment"
}

// startsAgain says what happens to the work of the agent after a review when Mendwire
// makes the update anew, which loses it.
func (p *Publisher) startsAgain(last proposal.Record, item bundle.Fix) string {
	switch {
	case last.Rounds == 0 || item.Checks != nil || !p.Config.AnswersReviews():
		return ""
	case last.Rounds < p.Config.Agent.ReviewRounds:
		return "\n**Mendwire has made this update anew, so what the agent changed after reviews is not in it.** The agent works on these wishes again in the next run.\n"
	default:
		return "\n**Mendwire has made this update anew, so what the agent changed after reviews is not in it.** The agent has no round left to do that again, so a person has to.\n"
	}
}

// howToAsk tells people below a pull request that they can ask for a change.
func (p *Publisher) howToAsk() string {
	if !p.Config.AnswersReviews() {
		return ""
	}
	return fmt.Sprintf("\nDo you want something else? Request changes in a review, or begin a comment with `%s` and say what. An agent then works on it in the next run. It only hears people who may push to this repository.\n", proposal.ChangeCommand)
}
