package tracker

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/marker"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/redact"
	"github.com/yezz123/mendwire/internal/report"
	"github.com/yezz123/mendwire/internal/triage"
)

const (
	maxPart    = 8_000  // of the issue, or of one comment
	maxReport  = 20_000 // of everything together
	maxProblem = 1_000  // of one problem in a reply
)

// Request is an issue in which a person asks the agent to look at something.
type Request struct {
	Number int
	// Text is what people wrote, with any logs.
	Text string
	// IDs lists the vulnerabilities that the text names.
	IDs []string
	// Repositories lists the configured projects that the issue is about.
	Repositories []string

	own    *tracked // the issue, when it is Mendwire's own about a vulnerability
	unread error    // why nobody knows all that people corrected in it
	reply  *github.Comment
}

// replyRecord marks the comment that holds the agent's answer.
type replyRecord struct {
	Reply bool `json:"reply"`
}

var vulnerabilityID = regexp.MustCompile(`(?i)\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3}|PYSEC-\d{4}-\d+|GO-\d{4}-\d{4,}|RUSTSEC-\d{4}-\d{4})\b`)

// Request reads an issue and its comments.
func (t *Tracker) Request(ctx context.Context, number int) (Request, error) {
	request := Request{Number: number}
	if err := t.Check(ctx); err != nil {
		return request, err
	}
	name := t.Config.Tracker.Repository
	issue, err := t.GitHub.Issue(ctx, name, number)
	if err != nil {
		return request, err
	}
	comments, err := t.GitHub.Comments(ctx, name, number)
	if err != nil {
		return request, err
	}

	var state record
	var aboutFiles weaknessRecord
	var parts, written []string
	switch {
	case issue.Has(IssueLabel) && marker.Read(issue.Body, &state) && state.ID != "":
		t.spell(&state)
		var corrected []Correction
		corrected, request.unread = t.judged(ctx, comments)
		state.attach(corrected, request.unread)
		request.IDs, request.own = append(request.IDs, state.ID), &tracked{issue, state}
	case issue.Has(weaknessLabel) && marker.Read(issue.Body, &aboutFiles):
		state.Places = []place{{Repository: aboutFiles.Project.Repository}}
	default: // a person wrote it, perhaps around a text of Mendwire with its record
		parts = append(parts, excerpt(issue.Title), excerpt(marker.Strip(issue.Body)))
	}
	for _, comment := range comments {
		var record replyRecord
		if comment.Trusted() && marker.Read(comment.Body, &record) && record.Reply {
			request.reply = &comment
			continue
		}
		written = append(written, excerpt(comment.Body))
	}
	room := maxReport - utf8.RuneCountInString(strings.Join(parts, "\n\n"))
	request.Text = strings.Join(append(parts, newest(written, room)...), "\n\n")
	request.IDs = append(request.IDs, vulnerabilityIDs(request.Text)...)
	slices.Sort(request.IDs)
	request.IDs = slices.Compact(request.IDs)
	request.Repositories = t.about(state, request.Text)
	return request, nil
}

// excerpt prepares what one person wrote for the agent.
func excerpt(text string) string { return report.Shorten(redact.Text(text), maxPart) }

// newest returns the last comments that fit, because the last one usually says
// why somebody asks.
func newest(comments []string, room int) []string {
	first := len(comments)
	for first > 0 {
		room -= utf8.RuneCountInString(comments[first-1]) + len("\n\n")
		if room < 0 {
			break
		}
		first--
	}
	return comments[first:]
}

// vulnerabilityIDs returns the vulnerabilities that a text names, written in the
// usual way.
func vulnerabilityIDs(text string) []string {
	ids := vulnerabilityID.FindAllString(text, -1)
	for i, id := range ids {
		if prefix, rest, _ := strings.Cut(id, "-"); strings.EqualFold(prefix, "GHSA") {
			ids[i] = "GHSA-" + strings.ToLower(rest)
		} else {
			ids[i] = strings.ToUpper(id)
		}
	}
	return ids
}

// about returns the configured projects that are open in a record or that a
// text names. When there are none, it returns all of them.
func (t *Tracker) about(state record, text string) []string {
	var named, all []string
	for _, repository := range t.Config.Repositories {
		all = append(all, repository.Name)
		affected := slices.ContainsFunc(state.Places, func(p place) bool { return p.open() && strings.EqualFold(p.Repository, repository.Name) })
		if affected || namesRepository(text, repository.Name) {
			named = append(named, repository.Name)
		}
	}
	if len(named) == 0 {
		named = all
	}
	slices.Sort(named)
	return named
}

// namesRepository also finds links to a repository, and paths of its files. A
// name after "@" is a package.
func namesRepository(text, name string) bool {
	before, after := `(?i)(?:^|[^\w./@-]|\bgithub\.com/)`, `(?:\.git)?(?:$|[^\w.-]|\.(?:$|\W))`
	return regexp.MustCompile(before + regexp.QuoteMeta(name) + after).MatchString(text)
}

// Covers reports whether the request is about a finding. When the text names no
// vulnerability, a package that it names counts.
func (r Request) Covers(finding model.Finding) bool {
	if len(r.IDs) == 0 {
		return mentions(r.Text, finding.Component.Name)
	}
	return slices.ContainsFunc(finding.Advisory.IDs(), func(id string) bool {
		return slices.ContainsFunc(r.IDs, func(wanted string) bool { return strings.EqualFold(id, wanted) })
	})
}

// mentions reports whether a text contains the name of a package as a whole
// word.
func mentions(text, name string) bool {
	text, name = strings.ToLower(text), strings.ToLower(name)
	part := func(b byte) bool {
		return b == '-' || b == '_' || b == '/' || b >= '0' && b <= '9' || b >= 'a' && b <= 'z'
	}
	for offset := 0; name != ""; {
		index := strings.Index(text[offset:], name)
		if index < 0 {
			return false
		}
		start, end := offset+index, offset+index+len(name)
		if (start == 0 || !part(text[start-1])) && (end == len(text) || !part(text[end])) {
			return true
		}
		offset = start + 1
	}
	return false
}

// Answer writes the agent's answers under the issue, in one comment that later
// requests update, and takes the label off so that it can be added again.
func (t *Tracker) Answer(ctx context.Context, request Request, results []bundle.Repository) error {
	return t.Reply(ctx, request, reply(results))
}

// Refresh brings an issue of Mendwire's own in line with the results of a
// request, so that the next run does not go back to an earlier answer. What a
// newer run has written stays, except for the answer.
func (t *Tracker) Refresh(ctx context.Context, request Request, results bundle.Bundle) error {
	own := request.own
	if own == nil {
		return nil
	}
	done := t.begin()
	t.keepAnswers(&own.state, results, done.now)
	results, late := t.withoutLate(results, own.state.Places)
	records := map[string]*record{own.state.ID: &own.state}
	followIDs(map[string]*github.Issue{}, records, results)
	t.merge(records, results, nil, done.now)
	t.checkExposures(records, late)
	return errors.Join(request.unread, t.syncVulnerability(ctx, &own.issue, own.state, done))
}

// keepAnswers stores what the agent has found out for a person. A run that began
// in the meantime does not know it, but the next one finds it in the issue.
func (t *Tracker) keepAnswers(state *record, results bundle.Bundle, now time.Time) {
	if !t.Config.Triage.Mode.Shows() {
		return
	}
	for _, repository := range results.Repositories {
		for _, finding := range repository.Scan.Findings {
			p := state.find(repository.Name, finding.Component)
			if finding.Advisory.ID != state.ID || p == nil || !p.open() || p.Component != finding.Component.String() {
				continue
			}
			if found := latest(state, repository, finding, now); found != nil {
				state.keep(repository.Name, finding.Component, found)
			}
		}
	}
}

// reply is the text for what the agent found out.
func reply(results []bundle.Repository) string {
	var names, answers, problems []string
	waiting := 0
	for _, repository := range results {
		names = append(names, report.Escape(repository.Name))
		decided := triage.Decisions(repository.Scan.Findings, repository.Triage.Answers)
		if len(decided) > 0 && len(repository.Scan.Undecided) > 0 {
			problems = append(problems, fmt.Sprintf("**The priority for %s may be too low,** because the list of vulnerabilities that attackers use could not be read.\n\n", report.Escape(repository.Name)))
		}
		for _, item := range decided {
			advisory := item.Finding.Advisory
			answers = append(answers, fmt.Sprintf("## %s in %s: priority %s\n\nBecause %s.\n\n%s\n", report.Link(advisory.ID, advisory.URL), report.Code(item.Package), item.Priority,
				report.Escape(item.Why), describe(answer{repository.Name, repository.Commit, item.Answer}, false)))
		}
		waiting += repository.Triage.Waiting
		for _, problem := range slices.Concat(optional(repository.Error), repository.Scan.Problems, repository.Triage.Problems) {
			problems = append(problems, fmt.Sprintf("**Problem with %s:** %s\n\n", report.Escape(repository.Name), report.Escape(report.Shorten(problem, maxProblem))))
		}
	}

	text, left := fit(answers, maxList)
	if left > 0 {
		text += fmt.Sprintf("This comment has no room for %s. To see more, name one project.\n\n", report.Count(left, "more answer"))
	}
	shown, left := fit(problems, maxList/3)
	text += shown
	if left > 0 {
		text += fmt.Sprintf("This comment has no room for %s.\n\n", report.Count(left, "more problem"))
	}
	switch {
	case waiting > 0 && len(problems) > 0:
		text += report.Count(waiting, "more vulnerability") + " got no answer.\n"
	case waiting > 0:
		text += report.Count(waiting, "more vulnerability") + " got no answer within the cost limit.\n"
	case text == "":
		text = fmt.Sprintf("I looked in %s and found no known vulnerability that this issue names. "+
			"Name one, such as CVE-2026-1234, or a package that a project uses.\n", report.Some(names, maxNames))
	}
	return text
}

func optional(text string) []string {
	if text == "" {
		return nil
	}
	return []string{text}
}

// Reply writes a text as the reply to a request.
func (t *Tracker) Reply(ctx context.Context, request Request, text string) error {
	name := t.Config.Tracker.Repository
	body, err := marker.Append(text, replyRecord{Reply: true})
	if err != nil {
		return err
	}
	if request.reply != nil {
		err = t.GitHub.UpdateComment(ctx, name, request.reply.ID, body)
	} else {
		_, err = t.GitHub.CreateComment(ctx, name, request.Number, body)
	}
	if err != nil {
		return err
	}
	return t.GitHub.RemoveLabel(ctx, name, request.Number, TriageLabel)
}
