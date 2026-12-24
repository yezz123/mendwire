package tracker

import (
	"context"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/github"
)

const (
	evalLabel = "mendwire-eval"
	evalTitle = "Mendwire eval"
	// maxEval is the most bytes of a comment, a little under what GitHub takes.
	maxEval = 60_000
)

// PostEval adds the report of an eval as a comment on the open issue titled
// "Mendwire eval" that has the label mendwire-eval. Without one, it makes the
// label and the issue. When several issues fit, it takes the oldest. It returns
// the address of the issue. A public tracker gets nothing unless
// tracker.allow_public is set.
func (t *Tracker) PostEval(ctx context.Context, text string) (url string, err error) {
	if err := t.Check(ctx); err != nil {
		return "", err
	}
	name := t.Config.Tracker.Repository
	if err := t.GitHub.EnsureLabel(ctx, name, evalLabel, labelColor, "Results of the Mendwire eval"); err != nil {
		return "", err
	}
	known, err := t.GitHub.Issues(ctx, name, evalLabel)
	if err != nil {
		return "", err
	}
	// Issues lists by label, so every issue here has the label.
	known = slices.DeleteFunc(known, func(issue github.Issue) bool { return issue.State != "open" || issue.Title != evalTitle })
	var issue github.Issue
	if len(known) > 0 {
		issue = slices.MinFunc(known, func(a, b github.Issue) int { return a.Number - b.Number })
	} else if issue, err = t.GitHub.CreateIssue(ctx, name, evalTitle, "Every comment here is the result of one eval run.", []string{evalLabel}); err != nil {
		return "", err
	}
	if _, err := t.GitHub.CreateComment(ctx, name, issue.Number, fitEval(text)); err != nil {
		return "", err
	}
	return issue.URL, nil
}

// PostEvalOn adds the report of an eval as a comment on a pull request of the
// tracker's repository. It makes no issue and no label. A public tracker gets
// nothing unless tracker.allow_public is set.
func (t *Tracker) PostEvalOn(ctx context.Context, pullRequest int, text string) error {
	if err := t.Check(ctx); err != nil {
		return err
	}
	_, err := t.GitHub.CreateComment(ctx, t.Config.Tracker.Repository, pullRequest, fitEval(text))
	return err
}

// fitEval cuts a report that is too long for a comment at a line.
func fitEval(text string) string {
	if len(text) <= maxEval {
		return text
	}
	end := strings.LastIndexByte(text[:maxEval], '\n') + 1
	return text[:end] + "\nThe rest is left out, because a comment cannot be longer.\n"
}
