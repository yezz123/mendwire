package github

import (
	"context"
	"net/http"
	"net/url"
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

// CreateIssue opens an issue.
func (c *Client) CreateIssue(ctx context.Context, repository, title, body string, labels []string) (Issue, error) {
	var created Issue
	request := map[string]any{"title": title, "body": body, "labels": labels}
	err := c.call(ctx, http.MethodPost, "/repos/"+repository+"/issues", nil, request, &created)
	return created, err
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
