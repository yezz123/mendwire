package github

import (
	"cmp"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/httpx"
)

// Issue is an issue.
type Issue struct {
	Number    int        `json:"number"`
	URL       string     `json:"html_url"`
	Title     string     `json:"title"`
	Body      string     `json:"body"`
	State     string     `json:"state"`
	CreatedAt time.Time  `json:"created_at"` // for people
	ClosedAt  *time.Time `json:"closed_at"`
	Labels    []Label    `json:"labels"`
	// PullRequest is set when the issue is really a pull request.
	PullRequest *struct{} `json:"pull_request"`
}

// Label is a label of an issue.
type Label struct {
	Name string `json:"name"`
}

// Has reports whether the issue has a label. Case makes no difference on GitHub.
func (i Issue) Has(label string) bool {
	return slices.ContainsFunc(i.Labels, func(l Label) bool { return strings.EqualFold(l.Name, label) })
}

// Issues returns the issues with a label, the newest first: every open one, and
// the 2,000 closed ones that changed last. More and more of those pile up.
func (c *Client) Issues(ctx context.Context, repository, label string) ([]Issue, error) {
	const closedPages = 20
	path := "/repos/" + repository + "/issues"
	open, more, err := pages[Issue](ctx, c, path, url.Values{"labels": {label}, "state": {"open"}}, maxPages)
	if err != nil {
		return nil, err
	}
	if more {
		return nil, fmt.Errorf("%s has more than %d open issues with the label %q; close those that nobody will work on, or give some projects another tracker", repository, maxPages*pageSize, label)
	}
	query := url.Values{"labels": {label}, "state": {"closed"}, "sort": {"updated"}, "direction": {"desc"}}
	closed, _, err := pages[Issue](ctx, c, path, query, closedPages)
	if err != nil {
		return nil, err
	}
	// Somebody may close an issue between the two answers. Then it is in both,
	// and what the later one says counts.
	issues := slices.Concat(closed, open)
	issues = slices.DeleteFunc(issues, func(i Issue) bool { return i.PullRequest != nil })
	slices.SortStableFunc(issues, func(a, b Issue) int { return cmp.Compare(b.Number, a.Number) })
	return slices.CompactFunc(issues, func(a, b Issue) bool { return a.Number == b.Number }), nil
}

// OpenIssues returns up to 100 open issues with a label, the newest first.
func (c *Client) OpenIssues(ctx context.Context, repository, label string) ([]Issue, error) {
	found, _, err := pages[Issue](ctx, c, "/repos/"+repository+"/issues", url.Values{"labels": {label}, "state": {"open"}}, 1)
	return slices.DeleteFunc(found, func(i Issue) bool { return i.PullRequest != nil }), err
}

// Issue returns one issue.
func (c *Client) Issue(ctx context.Context, repository string, number int) (Issue, error) {
	var issue Issue
	err := c.call(ctx, http.MethodGet, "/repos/"+repository+"/issues/"+strconv.Itoa(number), nil, nil, &issue)
	return issue, err
}

// Comment is a comment on an issue.
type Comment struct {
	ID   int64  `json:"id"`
	Body string `json:"body"`
	// Association is what the author is to the repository, such as "MEMBER".
	Association string    `json:"author_association"`
	User        User      `json:"user"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	URL         string    `json:"html_url"`
	// IssueURL is the address of the issue in the API, which ends with its number.
	IssueURL string `json:"issue_url"`
}

// Issue returns the number of the issue or the pull request, or 0 when GitHub did not
// say it.
func (c Comment) Issue() int {
	number, _ := strconv.Atoi(c.IssueURL[strings.LastIndex(c.IssueURL, "/")+1:])
	return number
}

// Trusted reports whether an app, or somebody who belongs to the repository,
// wrote the comment. In a public repository anyone can write one.
func (c Comment) Trusted() bool {
	return c.User.Type == "Bot" || slices.Contains([]string{"OWNER", "MEMBER", "COLLABORATOR"}, c.Association)
}

// Comments returns the comments on an issue, oldest first.
func (c *Client) Comments(ctx context.Context, repository string, number int) ([]Comment, error) {
	return list[Comment](ctx, c, "/repos/"+repository+"/issues/"+strconv.Itoa(number)+"/comments", nil)
}

// CommentsSince returns those that were written or changed since a moment.
func (c *Client) CommentsSince(ctx context.Context, repository string, number int, since time.Time) ([]Comment, error) {
	query := url.Values{"since": {since.UTC().Format(time.RFC3339)}}
	return list[Comment](ctx, c, "/repos/"+repository+"/issues/"+strconv.Itoa(number)+"/comments", query)
}

// RecentComments returns the comments of all issues and pull requests that were written
// or changed since a moment, the latest first. It reads some pages at most, and reports
// whether there are more.
func (c *Client) RecentComments(ctx context.Context, repository string, since time.Time, limit int) (found []Comment, more bool, err error) {
	query := url.Values{"since": {since.UTC().Format(time.RFC3339)}, "sort": {"updated"}, "direction": {"desc"}}
	return pages[Comment](ctx, c, "/repos/"+repository+"/issues/comments", query, limit)
}

// CanWrite reports whether somebody may change the code of a repository. What a comment
// says about its author is not enough: it also calls those members who can only read.
func (c *Client) CanWrite(ctx context.Context, repository, user string) (bool, error) {
	var found struct {
		Permission string `json:"permission"`
	}
	err := c.call(ctx, http.MethodGet, "/repos/"+repository+"/collaborators/"+url.PathEscape(user)+"/permission", nil, nil, &found)
	if httpx.HasStatus(err, http.StatusNotFound) {
		return false, nil
	}
	return found.Permission == "admin" || found.Permission == "write", err
}

// CreateComment writes a comment.
func (c *Client) CreateComment(ctx context.Context, repository string, number int, body string) (Comment, error) {
	var created Comment
	err := c.call(ctx, http.MethodPost, "/repos/"+repository+"/issues/"+strconv.Itoa(number)+"/comments", nil, map[string]string{"body": body}, &created)
	return created, err
}

// UpdateComment replaces the text of a comment.
func (c *Client) UpdateComment(ctx context.Context, repository string, id int64, body string) error {
	return c.call(ctx, http.MethodPatch, "/repos/"+repository+"/issues/comments/"+strconv.FormatInt(id, 10), nil, map[string]string{"body": body}, nil)
}

// RemoveLabel takes a label off an issue. It does nothing when the issue does
// not have it.
func (c *Client) RemoveLabel(ctx context.Context, repository string, number int, label string) error {
	err := c.call(ctx, http.MethodDelete, "/repos/"+repository+"/issues/"+strconv.Itoa(number)+"/labels/"+url.PathEscape(label), nil, nil, nil)
	if httpx.HasStatus(err, http.StatusNotFound) {
		return nil
	}
	return err
}

// CreateIssue opens an issue.
func (c *Client) CreateIssue(ctx context.Context, repository, title, body string, labels []string) (Issue, error) {
	var created Issue
	request := map[string]any{"title": title, "body": body, "labels": labels}
	err := c.call(ctx, http.MethodPost, "/repos/"+repository+"/issues", nil, request, &created)
	return created, err
}

// CanAssign reports whether issues can be assigned to somebody. That takes access
// to the repository.
func (c *Client) CanAssign(ctx context.Context, repository, user string) (bool, error) {
	err := c.call(ctx, http.MethodGet, "/repos/"+repository+"/assignees/"+url.PathEscape(user), nil, nil, nil)
	if httpx.HasStatus(err, http.StatusNotFound) {
		return false, nil
	}
	return err == nil, err
}

// Assign adds people to an issue. GitHub leaves out those without access to the
// repository, and says nothing about it.
func (c *Client) Assign(ctx context.Context, repository string, number int, users []string) error {
	return c.call(ctx, http.MethodPost, "/repos/"+repository+"/issues/"+strconv.Itoa(number)+"/assignees", nil, map[string][]string{"assignees": users}, nil)
}

// IssueChange lists the fields to change. Empty fields stay as they are.
type IssueChange struct {
	Title       string `json:"title,omitempty"`
	Body        string `json:"body,omitempty"`
	State       string `json:"state,omitempty"`
	StateReason string `json:"state_reason,omitempty"`
}

// UpdateIssue changes an issue.
func (c *Client) UpdateIssue(ctx context.Context, repository string, number int, change IssueChange) error {
	return c.call(ctx, http.MethodPatch, "/repos/"+repository+"/issues/"+strconv.Itoa(number), nil, change, nil)
}

// EnsureLabel creates a label unless it exists.
func (c *Client) EnsureLabel(ctx context.Context, repository, name, color, description string) error {
	request := map[string]string{"name": name, "color": color, "description": description}
	err := c.call(ctx, http.MethodPost, "/repos/"+repository+"/labels", nil, request, nil)
	if httpx.HasStatus(err, http.StatusUnprocessableEntity) { // it exists already
		return nil
	}
	return err
}
