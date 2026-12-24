package github

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/yezz123/mendwire/internal/httpx"
)

// WorkflowRun is one run of a GitHub Actions workflow.
type WorkflowRun struct {
	ID         int64  `json:"id"`
	Path       string `json:"path"` // the workflow file
	Event      string `json:"event"`
	Status     string `json:"status"`
	Conclusion string `json:"conclusion"`
	// The rest is for people.
	Name      string    `json:"name"`
	Title     string    `json:"display_title"`
	URL       string    `json:"html_url"`
	StartedAt time.Time `json:"run_started_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Job is one job of a run.
type Job struct {
	ID         int64  `json:"id"`
	Name       string `json:"name"`
	URL        string `json:"html_url"`
	Conclusion string `json:"conclusion"`
}

// WorkflowRuns returns the 100 newest runs for a commit, newest first. Without a
// commit, it returns those for any.
func (c *Client) WorkflowRuns(ctx context.Context, repository, commit string) ([]WorkflowRun, error) {
	var page struct {
		Runs []WorkflowRun `json:"workflow_runs"`
	}
	query := url.Values{"per_page": {strconv.Itoa(pageSize)}}
	if commit != "" {
		query.Set("head_sha", commit)
	}
	err := c.call(ctx, http.MethodGet, "/repos/"+repository+"/actions/runs", query, nil, &page)
	return page.Runs, err
}

// Jobs returns up to 100 jobs from the latest attempt of a run.
func (c *Client) Jobs(ctx context.Context, repository string, run int64) ([]Job, error) {
	var page struct {
		Jobs []Job `json:"jobs"`
	}
	query := url.Values{"filter": {"latest"}, "per_page": {strconv.Itoa(pageSize)}}
	err := c.call(ctx, http.MethodGet, "/repos/"+repository+"/actions/runs/"+strconv.FormatInt(run, 10)+"/jobs", query, nil, &page)
	return page.Jobs, err
}

// JobLog returns the log of a job. GitHub sends it from another host, which
// does not get the token.
func (c *Client) JobLog(ctx context.Context, repository string, job int64) (string, error) {
	path := "/repos/" + repository + "/actions/jobs/" + strconv.FormatInt(job, 10) + "/logs"
	token, err := c.tokenFor(ctx, path)
	if err != nil {
		return "", err
	}
	data, err := c.http.Bytes(ctx, httpx.Request{URL: c.baseURL + path, Header: header(token)})
	return string(data), err
}
