package proposal

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/redact"
	"github.com/yezz123/mendwire/internal/report"
)

// ChangeCommand starts a comment that asks for a change. GitHub lets nobody request
// changes on a pull request of their own, and with the token of a person, Mendwire's
// pull requests belong to that person.
const ChangeCommand = "/change"

// Everybody can comment in a public repository, so all of this has limits.
const (
	maxAsks    = 20     // that one round answers
	maxAskers  = 20     // people whose rights are looked up
	maxLines   = 30     // comments on lines in one review
	maxAsk     = 4000   // characters of one text
	maxHunk    = 1000   // characters of the change around a line
	maxAllAsks = 60_000 // characters of all texts together
)

// Ask is what a person wants from an open pull request: a review that requests changes,
// or a comment that starts with the command.
type Ask struct {
	ID, URL string
	Text    string // may be empty when there are lines
	Lines   []AskedLine
	// Cut says that it was too long, so that a part of it is missing.
	Cut bool
}

// AskedLine is a comment on a line of the change.
type AskedLine struct {
	File string
	Line int // 0 when the line is gone
	// Change is the end of the change around the line.
	Change string
	Text   string
}

// asked is an ask of somebody whose rights nobody has looked up yet.
type asked struct {
	Ask
	login   string
	trusted bool
	at      time.Time
}

// Asks returns what people want changed in a pull request and nobody has answered yet,
// the oldest first. Only those who may change the code of the repository are heard. The
// job that publishes asks again, because it cannot trust the job that ran a project's
// code. With an error, some asks can be missing.
func Asks(ctx context.Context, client *github.Client, repository string, number int, record Record) ([]Ask, error) {
	reviews, err := client.Reviews(ctx, repository, number)
	if err != nil {
		return nil, err
	}
	lines, err := client.LineComments(ctx, repository, number)
	if err != nil {
		return nil, err
	}
	comments, err := client.Comments(ctx, repository, number)
	if err != nil {
		return nil, err
	}
	found := slices.DeleteFunc(everyAsk(reviews, lines, comments), func(a asked) bool { return slices.Contains(record.Answered, a.ID) })
	heard, err := ofWriters(ctx, client, repository, found)
	return oneRound(heard), err
}

// everyAsk reads what anybody asked for, the oldest first.
func everyAsk(reviews []github.Review, lines []github.LineComment, comments []github.Comment) []asked {
	var found []asked
	taken := map[int64]bool{} // the reviews that are an ask as a whole
	for _, review := range reviews {
		text, command := commanded(review.Body)
		if !review.User.Person() || !command && review.State != "CHANGES_REQUESTED" || review.State == "DISMISSED" || review.State == "PENDING" {
			continue
		}
		ask := asked{login: review.User.Login, trusted: github.Comment{Association: review.Association}.Trusted(), at: review.SubmittedAt}
		ask.ID, ask.URL = "review-"+strconv.FormatInt(review.ID, 10), review.URL
		ask.Text, ask.Cut = shortened(text, maxAsk)
		for _, line := range lines {
			if line.Review != review.ID || !strings.EqualFold(line.User.Login, review.User.Login) {
				continue
			}
			taken[line.ID] = true
			if len(ask.Lines) == maxLines {
				ask.Cut = true
				continue
			}
			said, cut := asLine(line)
			if said.Text != "" {
				ask.Lines, ask.Cut = append(ask.Lines, said), ask.Cut || cut
			}
		}
		found = append(found, ask)
	}
	for _, line := range lines {
		if said, cut := asLine(line); !taken[line.ID] && isCommand(line.Comment) {
			ask := single("line-", line.Comment)
			ask.Lines, ask.Text, ask.Cut = []AskedLine{said}, "", cut
			found = append(found, ask)
		}
	}
	for _, comment := range comments {
		if isCommand(comment) {
			found = append(found, single("comment-", comment))
		}
	}
	slices.SortStableFunc(found, func(a, b asked) int { return a.at.Compare(b.at) })
	// A review without a word asks for nothing.
	return slices.DeleteFunc(found, func(a asked) bool {
		return a.Text == "" && !slices.ContainsFunc(a.Lines, func(line AskedLine) bool { return line.Text != "" })
	})
}

func isCommand(comment github.Comment) bool {
	_, command := commanded(comment.Body)
	return command && comment.User.Person()
}

// single is an ask that is only one comment.
func single(kind string, comment github.Comment) asked {
	ask := asked{login: comment.User.Login, trusted: comment.Trusted(), at: comment.CreatedAt}
	ask.ID, ask.URL = kind+strconv.FormatInt(comment.ID, 10), comment.URL
	text, _ := commanded(comment.Body)
	ask.Text, ask.Cut = shortened(text, maxAsk)
	return ask
}

func asLine(comment github.LineComment) (said AskedLine, cut bool) {
	text, _ := commanded(comment.Body)
	said = AskedLine{File: comment.Path, Line: comment.Line}
	said.Text, cut = shortened(text, maxAsk)
	change := []rune(redact.Text(report.Printable(comment.Hunk))) // before cutting, which could split a key
	said.Change = string(change[max(0, len(change)-maxHunk):])
	return said, cut
}

// commanded returns what a person says in a comment that everybody can see, and whether
// it starts with the command. The command itself is left out.
func commanded(comment string) (text string, command bool) {
	text = strings.TrimSpace(github.Visible(comment))
	if len(text) < len(ChangeCommand) || !strings.EqualFold(text[:len(ChangeCommand)], ChangeCommand) {
		return text, false
	}
	rest := text[len(ChangeCommand):]
	if rest != "" && !strings.ContainsAny(rest[:1], " \t\r\n:,") {
		return text, false // another word, such as "/changelog"
	}
	return strings.TrimSpace(strings.TrimLeft(rest, " \t\r\n:,")), true
}

func shortened(text string, limit int) (short string, cut bool) {
	text = strings.TrimSpace(redact.Text(report.Printable(text)))
	short = report.Shorten(text, limit)
	return short, short != text
}

// ofWriters keeps the asks of people who may change the code. It begins with those who
// belong to the repository, so that strangers cannot use up the limit.
func ofWriters(ctx context.Context, client *github.Client, repository string, found []asked) ([]Ask, error) {
	var logins []string
	for _, trusted := range []bool{true, false} {
		for _, ask := range found {
			if login := strings.ToLower(ask.login); ask.trusted == trusted && !slices.Contains(logins, login) {
				logins = append(logins, login)
			}
		}
	}
	var problems []error
	if len(logins) > maxAskers {
		problems = append(problems, fmt.Errorf("more than %d people ask for changes, so some of them were not heard", maxAskers))
		logins = logins[:maxAskers]
	}
	writers := map[string]bool{}
	for _, login := range logins {
		allowed, err := client.CanWrite(ctx, repository, login)
		if err != nil {
			problems = append(problems, fmt.Errorf("nobody knows whether %s may change the code: %w", login, err))
		}
		writers[login] = allowed && err == nil
	}
	var heard []Ask
	for _, ask := range found {
		if writers[strings.ToLower(ask.login)] {
			heard = append(heard, ask.Ask)
		}
	}
	return heard, errors.Join(problems...)
}

// oneRound leaves the asks for a later round that are too many or too long together.
func oneRound(asks []Ask) []Ask {
	size := 0
	for i, ask := range asks {
		size += len(ask.Text)
		for _, line := range ask.Lines {
			size += len(line.Text) + len(line.Change)
		}
		if i > 0 && size > maxAllAsks || i == maxAsks {
			return asks[:i]
		}
	}
	return asks
}
