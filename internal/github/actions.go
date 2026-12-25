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

// Artifact is something that a workflow run kept, as a zip archive.
type Artifact struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	Size      int64     `json:"size_in_bytes"`
	Expired   bool      `json:"expired"`
	CreatedAt time.Time `json:"created_at"`
	Run       struct {
		ID             int64 `json:"id"`
		Repository     int64 `json:"repository_id"`
		HeadRepository int64 `json:"head_repository_id"`
	} `json:"workflow_run"`
}

// FromFork reports whether the run worked on a commit of another repository.
// Anybody can start one with a pull request, and keep there what they want.
func (a Artifact) FromFork() bool { return a.Run.Repository != a.Run.HeadRepository }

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

// JobLog returns the log of a job.
func (c *Client) JobLog(ctx context.Context, repository string, job int64) (string, error) {
	data, err := c.download(ctx, "/repos/"+repository+"/actions/jobs/"+strconv.FormatInt(job, 10)+"/logs")
	return string(data), err
}

// Artifacts returns the latest 100 artifacts with a name, in no special order, and
// reports whether there are more.
func (c *Client) Artifacts(ctx context.Context, repository, name string) (found []Artifact, more bool, err error) {
	var page struct {
		Total     int        `json:"total_count"`
		Artifacts []Artifact `json:"artifacts"`
	}
	query := url.Values{"name": {name}, "per_page": {strconv.Itoa(pageSize)}}
	err = c.call(ctx, http.MethodGet, "/repos/"+repository+"/actions/artifacts", query, nil, &page)
	return page.Artifacts, page.Total > len(page.Artifacts), err
}

// Archive returns the zip archive of an artifact.
func (c *Client) Archive(ctx context.Context, repository string, artifact int64) ([]byte, error) {
	return c.download(ctx, "/repos/"+repository+"/actions/artifacts/"+strconv.FormatInt(artifact, 10)+"/zip")
}

// download returns a file. GitHub sends it from another host, which does not get
// the token.
func (c *Client) download(ctx context.Context, path string) ([]byte, error) {
	token, err := c.tokenFor(ctx, path)
	if err != nil {
		return nil, err
	}
	return c.http.Bytes(ctx, httpx.Request{URL: c.baseURL + path, Header: header(token)})
}
