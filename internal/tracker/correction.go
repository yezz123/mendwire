package tracker

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/marker"
	"github.com/yezz123/mendwire/internal/publish"
	"github.com/yezz123/mendwire/internal/redact"
	"github.com/yezz123/mendwire/internal/report"
	"github.com/yezz123/mendwire/internal/triage"
)

// A person corrects an answer of the agent with a comment under the issue:
//
//	/correct affected in acme/shop
//	The upload page opens every archive that a visitor sends.
//
// GitHub is the only place that holds it. So it is gone as soon as somebody deletes the
// comment, and no file of a run can invent one.

const (
	correctCommand = "/correct"
	correctionPage = "https://mendwire.dev/memory#when-an-answer-is-wrong"
	// CorrectionDays is how long one counts after its last change. That is about as long
	// as the entry for ignore that an issue suggests.
	CorrectionDays = 180
	maxWhy         = 500 // characters of the reason
	// Anybody can write comments in a public repository, so reading them has limits.
	maxCommentPages = 100
	maxAuthors      = 100
	maxCorrected    = 200 // issues to read
	maxShown        = 20  // in one issue
)

var correctForm = regexp.MustCompile(`(?i)^/correct[ \t]+(not[ \t-]+affected|affected)(?:[ \t]+in[ \t]+` + "`?" + `([\w.-]+/[\w.-]+?)` + "`?" + `)?[ \t]*(?:[.:,][ \t]*(.*))?$`)

// Correction is a comment that corrects an answer, or that tries to.
type Correction struct {
	triage.Correction
	// Problem says why it does not count. It is empty when it does.
	Problem string `json:"problem,omitempty"`

	comment github.Comment
	allowed bool  // whether its author may decide
	unknown error // why nobody knows that
}

// said is what the agent had answered when a person corrected it, if anybody knows. The
// agent answers again after that, so the issue keeps it.
type said struct {
	Comment int64          `json:"comment"`
	Verdict triage.Verdict `json:"answer,omitempty"`
	Reason  string         `json:"reason,omitempty"`
}

// Corrections returns all comments that correct an answer, the newest first. Those with
// a problem do not count. It also fails when there was too much to read, and then returns
// what it has.
func (t *Tracker) Corrections(ctx context.Context) ([]Correction, error) {
	if err := t.Check(ctx); err != nil {
		return nil, err
	}
	comments, unread := t.corrections(ctx)
	var all []Correction
	for i, number := range numbersOf(comments) {
		if i == maxCorrected {
			unread = errors.Join(unread, fmt.Errorf("more than %d issues have a comment that starts with %s", maxCorrected, correctCommand))
			break
		}
		issue, err := t.GitHub.Issue(ctx, t.Config.Tracker.Repository, number)
		if err != nil {
			unread = errors.Join(unread, err)
			continue
		}
		var state record
		if !issue.Has(IssueLabel) || !marker.Read(issue.Body, &state) || state.ID == "" {
			state = record{} // the comment has nothing to correct
		}
		t.spell(&state)
		all = append(all, state.corrected(under(comments, number))...)
	}
	slices.SortStableFunc(all, func(a, b Correction) int { return b.Written.Compare(a.Written) })
	return all, unread
}

// Corrected returns what counts, for an agent. It never fails: without all of it, the
// agent can still answer, and the result says what is missing.
func (t *Tracker) Corrected(ctx context.Context) triage.Corrections {
	return Counting(t.Corrections(ctx))
}

// Counting keeps the corrections that count.
func Counting(all []Correction, unread error) triage.Corrections {
	counting := triage.Corrections{Known: []triage.Correction{}}
	for _, c := range all {
		if c.Problem == "" {
			counting.Known = append(counting.Known, c.Correction)
		}
	}
	if unread != nil {
		counting.Problem = "not everything that people corrected is known: " + redact.Text(report.Plain(unread.Error()))
	}
	return counting
}

// corrections reads the comments that correct an answer, from all issues.
func (t *Tracker) corrections(ctx context.Context) ([]Correction, error) {
	comments, more, err := t.GitHub.RecentComments(ctx, t.Config.Tracker.Repository, t.oldest(), maxCommentPages)
	if err != nil {
		return nil, fmt.Errorf("the comments could not be read: %w", err)
	}
	if more {
		err = fmt.Errorf("%s has more new comments than Mendwire reads; give the issues a repository of their own", t.Config.Tracker.Repository)
	}
	found, unread := t.judged(ctx, comments)
	return found, errors.Join(err, unread)
}

// oldest is when a correction was last changed that still counts.
func (t *Tracker) oldest() time.Time { return t.Now().AddDate(0, 0, -CorrectionDays) }

// judged keeps the comments that start with the command, and asks GitHub about each of
// their authors. It begins with those who belong to the repository, so that strangers
// cannot use up the limit.
func (t *Tracker) judged(ctx context.Context, comments []github.Comment) ([]Correction, error) {
	var found []Correction
	for _, comment := range comments {
		if first, _ := opening(comment.Body); strings.HasPrefix(strings.ToLower(first), correctCommand) && comment.User.Person() && !lastChange(comment).Before(t.oldest()) {
			found = append(found, Correction{comment: comment})
		}
	}
	order := make([]*Correction, len(found))
	for i := range found {
		order[i] = &found[i]
	}
	slices.SortStableFunc(order, func(a, b *Correction) int {
		switch {
		case a.comment.Trusted() == b.comment.Trusted():
			return 0
		case a.comment.Trusted():
			return -1
		}
		return 1
	})
	authors := map[string]Correction{}
	var problems []error
	for _, c := range order {
		login := c.comment.User.Login
		author, asked := authors[login]
		if !asked {
			if len(authors) < maxAuthors {
				author.allowed, author.unknown = t.GitHub.CanWrite(ctx, t.Config.Tracker.Repository, login)
			} else {
				author.unknown = fmt.Errorf("more than %d people have written %s", maxAuthors, correctCommand)
			}
			if author.unknown != nil {
				problems = append(problems, fmt.Errorf("nobody knows whether %s may decide: %w", login, author.unknown))
			}
			authors[login] = author
		}
		c.allowed, c.unknown = author.allowed, author.unknown
	}
	return found, errors.Join(problems...)
}

// opening splits what a person sees of a comment into its first line and the rest.
func opening(comment string) (first, rest string) {
	first, rest, _ = strings.Cut(strings.TrimSpace(publish.Visible(comment)), "\n")
	return strings.TrimSpace(first), rest
}

func numbersOf(comments []Correction) []int {
	var numbers []int
	for _, c := range comments {
		if number := c.comment.Issue(); number > 0 && !slices.Contains(numbers, number) {
			numbers = append(numbers, number)
		}
	}
	return numbers
}

// under returns the comments of one issue.
func under(comments []Correction, number int) []Correction {
	return slices.DeleteFunc(slices.Clone(comments), func(c Correction) bool { return c.comment.Issue() != number })
}

// corrected reads the comments under an issue: what they say about the vulnerability,
// and what is wrong with the others.
func (r *record) corrected(comments []Correction) []Correction {
	all := slices.Clone(comments)
	slices.SortStableFunc(all, func(a, b Correction) int { return lastChange(b.comment).Compare(lastChange(a.comment)) })
	latest := map[string]bool{} // the projects that a newer one is about
	for i := range all {
		c := &all[i]
		r.read(c)
		if c.Problem != "" {
			continue
		}
		if latest[c.Repository] {
			c.Problem = "a newer one took its place"
			continue
		}
		latest[c.Repository] = true
	}
	return all
}

// lastChange is when a person last changed a comment. An edit renews it.
func lastChange(comment github.Comment) time.Time {
	if comment.UpdatedAt.After(comment.CreatedAt) {
		return comment.UpdatedAt
	}
	return comment.CreatedAt
}

func (r *record) read(c *Correction) {
	comment := c.comment
	c.Vulnerability, c.By, c.Link, c.Written = r.ID, comment.User.Login, comment.URL, lastChange(comment)
	first, rest := opening(comment.Body)
	parts := correctForm.FindStringSubmatch(first)
	if parts == nil {
		parts = make([]string, 4)
	}
	c.Reason = report.Shorten(redact.Text(report.Plain(parts[3]+"\n"+rest)), maxWhy)
	c.Verdict = triage.Affected
	if strings.HasPrefix(strings.ToLower(parts[1]), "not") {
		c.Verdict = triage.NotAffected
	}
	switch {
	case c.unknown != nil:
		c.Problem = "GitHub did not say whether its author may change the repository with the issues"
	case !c.allowed:
		c.Problem = "only people who may change the repository with the issues can correct an answer"
	case r.ID == "":
		c.Problem = "it is not under an issue of Mendwire about a vulnerability"
	case parts[1] == "":
		c.Verdict = ""
		c.Problem = "the first line has to be `/correct affected` or `/correct not affected`"
	case c.Reason == "":
		c.Problem = "it does not say why; write the reason below the first line"
	default:
		c.Repository, c.Problem = r.meant(parts[2], c.Written)
	}
	if c.Problem != "" {
		return
	}
	for _, p := range r.Places {
		if name := nameOf(p.Component); p.Repository == c.Repository && !slices.Contains(c.Packages, name) {
			c.Packages = append(c.Packages, name)
		}
	}
	c.Said, c.Because = r.before(c)
}

// meant returns the project that a correction is about: the one that it names, or the
// only one that the issue had open at that time.
func (r *record) meant(name string, at time.Time) (repository, problem string) {
	var listed, open []string
	for _, p := range r.Places {
		if !slices.Contains(listed, p.Repository) {
			listed = append(listed, p.Repository)
		}
		if !p.FirstSeen.After(at) && (p.open() || p.ResolvedAt.After(at)) && !slices.Contains(open, p.Repository) {
			open = append(open, p.Repository)
		}
	}
	if name != "" {
		index := slices.IndexFunc(listed, func(known string) bool { return strings.EqualFold(known, name) })
		if index < 0 {
			return "", "this issue is not about " + name
		}
		return listed[index], ""
	}
	if len(open) == 0 {
		open = listed
	}
	if len(open) != 1 {
		return "", "the issue is about several projects; name one, as in `/correct affected in " + open[0] + "`"
	}
	return open[0], ""
}

// before returns what the agent had answered when a person corrected it.
func (r *record) before(c *Correction) (verdict triage.Verdict, reason string) {
	for _, known := range r.Corrected {
		if known.Comment == c.comment.ID {
			return known.Verdict, known.Reason
		}
	}
	for _, a := range r.Answers {
		if a.Repository == c.Repository && !a.Asked.After(c.Written) {
			return a.Verdict, a.Reason
		}
	}
	return "", ""
}

// attach adds what people corrected to a record, before the answers of a run change it.
// When not all of it could be read, an issue that misses a correction stays as it is: else
// it would lose it, and the agent's answer could lower the priority again.
func (r *record) attach(comments []Correction, unread error) {
	missing := func(known said) bool {
		return !slices.ContainsFunc(comments, func(c Correction) bool { return c.comment.ID == known.Comment && c.unknown == nil })
	}
	if r.waits = unread != nil && slices.ContainsFunc(r.Corrected, missing); r.waits {
		return
	}
	r.corrections = r.corrected(comments)
	r.Corrected = nil
	for _, c := range r.corrections {
		if c.Problem == "" {
			r.Corrected = append(r.Corrected, said{c.comment.ID, c.Said, c.Because})
		}
	}
}

// overrules reports whether a person's "affected" stands against an answer of the agent.
// It is the rule that triage has too. The answers come from the job that runs code of the
// projects, so nobody trusts them to follow it.
func (r *record) overrules(a *answer) bool {
	return r != nil && a != nil && a.Verdict == triage.NotAffected && slices.ContainsFunc(r.corrections, func(c Correction) bool {
		return c.Problem == "" && c.Verdict == triage.Affected && c.Repository == a.Repository && slices.Contains(c.Packages, a.Package)
	})
}

// correctionsText shows what people corrected. A comment that has a mistake is there
// too, so that nobody waits in vain. One of somebody who may not decide is left out,
// because anybody could fill the issue with those.
func (r *record) correctionsText() string {
	shown := slices.DeleteFunc(slices.Clone(r.corrections), func(c Correction) bool { return !c.allowed })
	if len(shown) == 0 {
		return ""
	}
	var out strings.Builder
	out.WriteString("\n### What people corrected\n\n")
	for _, c := range shown[:min(len(shown), maxShown)] {
		who := fmt.Sprintf("%s in %s on %s", report.Code(c.By), report.Link("a comment", c.Link), c.Written.Format(time.DateOnly))
		if c.Problem != "" { // it holds nothing that a stranger wrote
			fmt.Fprintf(&out, "- What %s wrote does not count: %s.\n", who, c.Problem)
			continue
		}
		fmt.Fprintf(&out, "- %s is **%s**, says %s.", report.Escape(c.Repository), c.Verdict, who)
		if c.Reason != "" {
			fmt.Fprintf(&out, " %s", report.Escape(c.Reason))
		}
		out.WriteString("\n")
	}
	if more := len(shown) - maxShown; more > 0 {
		fmt.Fprintf(&out, "- and %d more\n", more)
	}
	out.WriteString("\nTo take one back, delete the comment.\n")
	return out.String()
}
