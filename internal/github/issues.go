package github

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/yezz123/mendwire/internal/httpx"
)

func itoa(number int) string { return strconv.Itoa(number) }

// Issue is an issue.
type Issue struct {
	Number    int        `json:"number"`
	URL       string     `json:"html_url"`
	Title     string     `json:"title"`
	Body      string     `json:"body"`
	State     string     `json:"state"`
	CreatedAt time.Time  `json:"created_at"`
	ClosedAt  *time.Time `json:"closed_at"`
	// PullRequest is set when the issue is really a pull request.
	PullRequest *struct{} `json:"pull_request"`
}

// Issues returns every issue with a label, open or closed.
func (c *Client) Issues(ctx context.Context, repository, label string) ([]Issue, error) {
	all, err := list[Issue](ctx, c, "/repos/"+repository+"/issues", url.Values{"labels": {label}, "state": {"all"}})
	issues := all[:0]
	for _, issue := range all {
		if issue.PullRequest == nil {
			issues = append(issues, issue)
		}
	}
	return issues, err
}

// Issue returns one issue.
func (c *Client) Issue(ctx context.Context, repository string, number int) (Issue, error) {
	var issue Issue
	err := c.call(ctx, http.MethodGet, "/repos/"+repository+"/issues/"+itoa(number), nil, nil, &issue)
	return issue, err
}

// Comment is a comment on an issue.
type Comment struct {
	ID   int64  `json:"id"`
	URL  string `json:"html_url"`
	Body string `json:"body"`
	// Association is what the author is to the repository, such as "MEMBER".
	Association string `json:"author_association"`
	User        struct {
		Type string `json:"type"`
	} `json:"user"`
}

// Trusted reports whether an app, or somebody who belongs to the repository,
// wrote the comment. In a public repository anyone can write one.
func (c Comment) Trusted() bool {
	return c.User.Type == "Bot" || slices.Contains([]string{"OWNER", "MEMBER", "COLLABORATOR"}, c.Association)
}

// Comments returns the comments on an issue, oldest first.
func (c *Client) Comments(ctx context.Context, repository string, number int) ([]Comment, error) {
	return list[Comment](ctx, c, "/repos/"+repository+"/issues/"+itoa(number)+"/comments", nil)
}

// CreateComment writes a comment.
func (c *Client) CreateComment(ctx context.Context, repository string, number int, body string) (Comment, error) {
	var created Comment
	err := c.call(ctx, http.MethodPost, "/repos/"+repository+"/issues/"+itoa(number)+"/comments", nil, map[string]string{"body": body}, &created)
	return created, err
}

// UpdateComment replaces the text of a comment.
func (c *Client) UpdateComment(ctx context.Context, repository string, id int64, body string) error {
	return c.call(ctx, http.MethodPatch, "/repos/"+repository+"/issues/comments/"+strconv.FormatInt(id, 10), nil, map[string]string{"body": body}, nil)
}

// RemoveLabel takes a label off an issue. It does nothing when the issue does
// not have it.
func (c *Client) RemoveLabel(ctx context.Context, repository string, number int, label string) error {
	err := c.call(ctx, http.MethodDelete, "/repos/"+repository+"/issues/"+itoa(number)+"/labels/"+url.PathEscape(label), nil, nil, nil)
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

// Assign adds people to an issue. GitHub leaves out those who cannot see the
// repository, without an error, so Assign returns who is assigned now.
func (c *Client) Assign(ctx context.Context, repository string, number int, users []string) ([]string, error) {
	var issue struct {
		Assignees []struct {
			Login string `json:"login"`
		} `json:"assignees"`
	}
	err := c.call(ctx, http.MethodPost, "/repos/"+repository+"/issues/"+itoa(number)+"/assignees", nil, map[string][]string{"assignees": users}, &issue)
	var assigned []string
	for _, user := range issue.Assignees {
		assigned = append(assigned, user.Login)
	}
	return assigned, err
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
	return c.call(ctx, http.MethodPatch, "/repos/"+repository+"/issues/"+itoa(number), nil, change, nil)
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
