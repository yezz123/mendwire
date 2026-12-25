package publish

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/marker"
	"github.com/yezz123/mendwire/internal/memory"
	"github.com/yezz123/mendwire/internal/proposal"
	"github.com/yezz123/mendwire/internal/redact"
	"github.com/yezz123/mendwire/internal/report"
)

// maxRequests is how many requests to GitHub the decisions about one repository may
// take. A normal one needs one, and two more for each pull request that counts.
const maxRequests = 100

// Decisions returns what people decided about Mendwire's pull requests in one
// repository: the latest ones that a person closed without merging, with the reason if
// that person wrote one. What is stored gives way to this list, so it is complete or
// an error.
func (p *Publisher) Decisions(ctx context.Context, repository string, now time.Time) ([]memory.Fact, error) {
	hub, since := p.GitHub.Limited(maxRequests), now.AddDate(0, 0, -memory.MaxDays)
	pulls, err := hub.ClosedPullRequests(ctx, repository, since)
	if err != nil {
		return nil, err
	}
	for _, pull := range pulls {
		// After the owner has a new name, no branch would look like one of ours, and an
		// empty list would delete what is still true.
		if err := memory.CheckLink(pull.URL, repository); err != nil {
			return nil, err
		}
	}
	pulls = slices.DeleteFunc(pulls, func(pull github.PullRequest) bool {
		return !declined(repository, pull) || pull.ClosedAt.Before(since)
	})
	slices.SortStableFunc(pulls, func(a, b github.PullRequest) int { return b.ClosedAt.Compare(*a.ClosedAt) })
	var decisions []memory.Fact
	for _, pull := range pulls {
		if len(decisions) == memory.MaxDecisions {
			break
		}
		closer, err := hub.Closer(ctx, repository, pull.Number)
		if err != nil {
			return nil, err
		}
		if !closer.Person() { // Mendwire's own app, or one that tidies up
			continue
		}
		early := pull.ClosedAt.AddDate(0, 0, -1) // many give the reason before they close it
		comments, err := hub.CommentsSince(ctx, repository, pull.Number, early)
		if err != nil {
			return nil, err
		}
		said := reason(comments, closer, early)
		if said == "" && strings.HasPrefix(pull.Head.Ref, workaroundBranch) {
			continue // most likely the real update is in, and Mendwire asked for this
		}
		decision, err := asFact(pull, closer, said)
		if err != nil {
			return nil, fmt.Errorf("pull request %d: %w", pull.Number, err)
		}
		decisions = append(decisions, decision)
	}
	return decisions, nil
}

func asFact(pull github.PullRequest, closer github.User, said string) (memory.Fact, error) {
	text := ending(pull.Title)
	return memory.Fact{
		Kind: memory.Decision, Text: text + quoted(closer, said, memory.MaxText-utf8.RuneCountInString(text)),
		Link: pull.URL, Learned: pull.ClosedAt.UTC().Format(time.DateOnly),
	}.Clean()
}

// workaroundBranch starts the branch of every workaround, as in proposal.Branch. A
// person can change the title.
const workaroundBranch = "mendwire/workaround/"

// declined reports whether a pull request is one of Mendwire's that was closed
// without merging. Anybody can give a branch in a fork the same name, and copy the
// record of Mendwire into the text.
func declined(repository string, pull github.PullRequest) bool {
	owner, _, _ := strings.Cut(repository, "/")
	return pull.ClosedAt != nil && pull.MergedAt == nil && strings.HasPrefix(pull.Head.Ref, "mendwire/") &&
		strings.EqualFold(pull.Head.Label, owner+":"+pull.Head.Ref) && marker.Read(pull.Body, &proposal.Record{})
}

// Mendwire's own titles, which name what the pull request was about.
var (
	updateTitle     = regexp.MustCompile(`^\[mendwire\] Fix .+ in ([\w@/.:+~!-]+): update to ([\w@/.:+~!-]+(?:, [\w@/.:+~!-]+)*)$`)
	workaroundTitle = regexp.MustCompile(`^\[mendwire\] Temporary workaround for ([\w@/.:+~!-]+) in ([\w@/.:+~!-]+)$`)
)

const (
	maxName = 100 // of a pull request that a person gave another title
	maxWhat = 160 // of all that names one, so that there is room for the reason
)

// ending says which pull request was closed.
func ending(title string) string {
	what := `pull request "` + quotes.Replace(report.Shorten(redact.Text(report.Plain(title)), maxName)) + `"`
	if found := updateTitle.FindStringSubmatch(title); found != nil {
		what = fmt.Sprintf("update of `%s` to `%s`", found[1], found[2])
	} else if found := workaroundTitle.FindStringSubmatch(title); found != nil {
		what = fmt.Sprintf("workaround for `%s` in `%s`", found[1], found[2])
	}
	return "The " + report.Shorten(what, maxWhat) + " was closed without merging."
}

// unsaid matches the parts of a comment that its author did not say: what GitHub does
// not show, and quoted lines, also in a list. It matches code as well, and keeps that
// in its first group, because the signs have no meaning in there.
var unsaid = regexp.MustCompile("((?m:^[ \\t]*```)(?s:.*?)(?:(?m:^[ \\t]*```)|\\z)|`+[^`\\n]+`+)" +
	`|<!--(?s:.*?)(?:-->|\z)|(?m:^[ \t]*(?:(?:[-*+]|\d+[.)])[ \t]+)*>.*$)`)

// Visible returns what the author of a comment says in it, and everybody can see.
func Visible(comment string) string { return unsaid.ReplaceAllString(comment, "$1") }

// command matches a line that is only for a bot, such as "/retest" or "/assign @kim".
var command = regexp.MustCompile(`^/[\w-]+(?: @\S+)*(?: \S+)?$`)

// reason returns the last thing that the person who closed a pull request wrote about
// it since a moment, in one line. Whoever can close it has the right to decide, and
// what others wrote is not the reason. It is empty without such a comment.
func reason(comments []github.Comment, closer github.User, since time.Time) string {
	if closer.Login == "ghost" { // the one name for all accounts that are gone
		return ""
	}
	for _, comment := range slices.Backward(comments) {
		own := slices.ContainsFunc([]string{checksPass, checksFail, checksFailed}, func(start string) bool { return strings.HasPrefix(comment.Body, start) })
		if own || !strings.EqualFold(comment.User.Login, closer.Login) || comment.CreatedAt.Before(since) {
			continue
		}
		said := Visible(comment.Body)
		if !slices.ContainsFunc(strings.Split(said, "\n"), func(line string) bool {
			line = strings.TrimSpace(line)
			return line != "" && !command.MatchString(line)
		}) {
			continue
		}
		// A key is hidden before the text is cut, because a part of one does not look
		// like a key. Neither does one with an invisible character, which Plain drops.
		if text := redact.Text(report.Plain(said)); text != "" {
			return text
		}
	}
	return ""
}

// quotes replaces all signs that could look like the end of a quote.
var quotes = strings.NewReplacer(`"`, "'", "“", "'", "”", "'", "„", "'", "‟", "'", "″", "'", "＂", "'")

// quoted says who wrote a text, in some characters at most. Nothing in the text can
// look as if somebody else said it.
func quoted(author github.User, text string, room int) string {
	if text == "" {
		return ""
	}
	start := fmt.Sprintf(" `%s` wrote: \"", author.Login)
	return start + report.Shorten(quotes.Replace(text), room-utf8.RuneCountInString(start)-1) + `"`
}
