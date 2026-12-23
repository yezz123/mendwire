package github

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Repository is the part of a repository's description that Mendwire needs.
type Repository struct {
	FullName      string `json:"full_name"`
	DefaultBranch string `json:"default_branch"`
	Private       bool   `json:"private"`
	Archived      bool   `json:"archived"`
}

// Repository describes a repository.
func (c *Client) Repository(ctx context.Context, name string) (Repository, error) {
	var repository Repository
	err := c.call(ctx, http.MethodGet, "/repos/"+name, nil, nil, &repository)
	return repository, err
}

// PullRequest is a pull request.
type PullRequest struct {
	Number    int        `json:"number"`
	NodeID    string     `json:"node_id"`
	URL       string     `json:"html_url"`
	Title     string     `json:"title"`
	Body      string     `json:"body"`
	State     string     `json:"state"`
	Draft     bool       `json:"draft"`
	CreatedAt time.Time  `json:"created_at"`
	MergedAt  *time.Time `json:"merged_at"`
	// Mergeable is only set by PullRequest, and only once GitHub knows it.
	Mergeable *bool `json:"mergeable"`
	Head      struct {
		SHA string `json:"sha"`
		Ref string `json:"ref"`
	} `json:"head"`
}

// PullRequests returns every pull request made from a branch, newest first.
func (c *Client) PullRequests(ctx context.Context, repository, branch string) ([]PullRequest, error) {
	owner, _, _ := strings.Cut(repository, "/")
	query := url.Values{"head": {owner + ":" + branch}, "state": {"all"}, "sort": {"created"}, "direction": {"desc"}}
	return list[PullRequest](ctx, c, "/repos/"+repository+"/pulls", query)
}

// PullRequest returns one pull request.
func (c *Client) PullRequest(ctx context.Context, repository string, number int) (PullRequest, error) {
	var found PullRequest
	err := c.call(ctx, http.MethodGet, "/repos/"+repository+"/pulls/"+itoa(number), nil, nil, &found)
	return found, err
}

// NewPullRequest describes a pull request to open.
type NewPullRequest struct {
	Title string `json:"title"`
	Body  string `json:"body"`
	Head  string `json:"head"`
	Base  string `json:"base"`
	Draft bool   `json:"draft"`
}

// CreatePullRequest opens a pull request.
func (c *Client) CreatePullRequest(ctx context.Context, repository string, request NewPullRequest) (PullRequest, error) {
	var created PullRequest
	err := c.call(ctx, http.MethodPost, "/repos/"+repository+"/pulls", nil, request, &created)
	return created, err
}

// UpdatePullRequest replaces the title and the text of a pull request.
func (c *Client) UpdatePullRequest(ctx context.Context, repository string, number int, title, body string) error {
	change := map[string]string{"title": title, "body": body}
	return c.call(ctx, http.MethodPatch, "/repos/"+repository+"/pulls/"+itoa(number), nil, change, nil)
}

// SetDraft turns a pull request into a draft, or a draft into a pull request
// that is ready for review.
func (c *Client) SetDraft(ctx context.Context, pull PullRequest, draft bool) error {
	query := `mutation($input: MarkPullRequestReadyForReviewInput!) { markPullRequestReadyForReview(input: $input) { clientMutationId } }`
	if draft {
		query = `mutation($input: ConvertPullRequestToDraftInput!) { convertPullRequestToDraft(input: $input) { clientMutationId } }`
	}
	return c.graphql(ctx, query, map[string]string{"pullRequestId": pull.NodeID}, nil)
}
