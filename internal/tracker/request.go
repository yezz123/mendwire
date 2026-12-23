package tracker

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/marker"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/redact"
	"github.com/yezz123/mendwire/internal/report"
	"github.com/yezz123/mendwire/internal/triage"
)

const (
	maxPart   = 8_000  // of the issue, or of one comment
	maxReport = 20_000 // of everything together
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

	reply *github.Comment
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
	var parts []string
	if marker.Read(issue.Body, &state) && state.ID != "" { // Mendwire wrote the text itself
		request.IDs = append(request.IDs, state.ID)
		for _, p := range state.Places {
			if p.open() {
				request.Repositories = append(request.Repositories, p.Repository)
			}
		}
	} else {
		parts = append(parts, issue.Title, issue.Body)
	}
	for _, comment := range comments {
		var record replyRecord
		if marker.Read(comment.Body, &record) && record.Reply {
			request.reply = &comment
			continue
		}
		parts = append(parts, comment.Body)
	}
	for i, part := range parts {
		parts[i] = report.Shorten(redact.Text(part), maxPart)
	}
	request.Text = report.Shorten(strings.Join(parts, "\n\n"), maxReport)
	for _, id := range vulnerabilityID.FindAllString(request.Text, -1) {
		if prefix, rest, _ := strings.Cut(id, "-"); strings.EqualFold(prefix, "GHSA") {
			id = "GHSA-" + strings.ToLower(rest)
		} else {
			id = strings.ToUpper(id)
		}
		request.IDs = append(request.IDs, id)
	}
	for _, repository := range t.Config.Repositories {
		if mentions(request.Text, repository.Name) {
			request.Repositories = append(request.Repositories, repository.Name)
		}
	}
	slices.Sort(request.IDs)
	request.IDs = slices.Compact(request.IDs)
	request.Repositories = t.configured(request.Repositories)
	if len(request.Repositories) == 0 { // the text names none, so look everywhere
		for _, repository := range t.Config.Repositories {
			request.Repositories = append(request.Repositories, repository.Name)
		}
	}
	slices.Sort(request.Repositories)
	request.Repositories = slices.Compact(request.Repositories)
	return request, nil
}

// configured returns those repositories that the configuration lists, as it
// writes their names.
func (t *Tracker) configured(names []string) []string {
	var listed []string
	for _, name := range names {
		if repository, known := t.Config.Repository(name); known {
			listed = append(listed, repository.Name)
		}
	}
	return listed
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

// mentions reports whether a text contains a name as a whole word.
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

// Reply writes the answers under the issue, in one comment that later requests
// update, and takes the label off so that it can be added again.
func (t *Tracker) Reply(ctx context.Context, request Request, results []bundle.Repository) error {
	var out strings.Builder
	answered, waiting := 0, 0
	for _, repository := range results {
		for _, item := range triage.Decisions(repository.Scan.Findings, repository.Triage.Answers) {
			if answered++; answered > 1 {
				out.WriteString("\n")
			}
			advisory := item.Finding.Advisory
			fmt.Fprintf(&out, "## %s in %s: priority %s\n\nBecause %s.\n\n%s", report.Link(advisory.ID, advisory.URL), report.Code(item.Package), item.Priority,
				report.Escape(item.Why), describe(answer{repository.Name, repository.Commit, item.Answer}))
		}
		waiting += repository.Triage.Waiting
		for _, problem := range slices.Concat(optional(repository.Error), repository.Scan.Problems, repository.Triage.Problems) {
			fmt.Fprintf(&out, "\n**Problem with %s:** %s\n", report.Escape(repository.Name), report.Escape(problem))
		}
	}
	switch {
	case waiting > 0:
		fmt.Fprintf(&out, "\n%d more vulnerabilities got no answer within the cost limit.\n", waiting)
	case answered == 0 && out.Len() == 0:
		names := make([]string, len(results))
		for i, repository := range results {
			names[i] = report.Escape(repository.Name)
		}
		fmt.Fprintf(&out, "I looked in %s and found no known vulnerability that this issue names. "+
			"Name one, such as CVE-2026-1234, or a package that a project uses.\n", strings.Join(names, ", "))
	}
	return t.Answer(ctx, request, out.String())
}

func optional(text string) []string {
	if text == "" {
		return nil
	}
	return []string{text}
}

// Answer writes a text as the reply to a request.
func (t *Tracker) Answer(ctx context.Context, request Request, text string) error {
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
