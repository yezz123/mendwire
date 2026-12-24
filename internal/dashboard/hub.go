package dashboard

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/access"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/parallel"
	"github.com/yezz123/mendwire/internal/tracker"
)

// Hub is what GitHub knows about the work of Mendwire.
type Hub struct {
	Checked time.Time `json:"checked"`
	// Repositories is how many were asked. Without a mendwire.yml there are none.
	Repositories int        `json:"repositories"`
	Pulls        []Pull     `json:"pulls"`
	Workflows    []Workflow `json:"workflows"`
	Issues       []Issue    `json:"issues"`
	Problems     []string   `json:"problems"`
}

// Pull is an open pull request that Mendwire made.
type Pull struct {
	Repository string    `json:"repository"`
	Number     int       `json:"number"`
	Title      string    `json:"title"`
	URL        string    `json:"url"`
	Draft      bool      `json:"draft"`
	Checks     Checks    `json:"checks"`
	Created    time.Time `json:"created"`
}

// Checks says how the project's own CI ends on a pull request.
type Checks string

// The ways in which checks end.
const (
	ChecksPassed  Checks = "passed"
	ChecksFailed  Checks = "failed"
	ChecksRunning Checks = "running"
	ChecksNone    Checks = "none"
)

// Workflow is a run of GitHub Actions in the repository with the issues, which
// normally is the one that runs Mendwire.
type Workflow struct {
	Repository string    `json:"repository"`
	Name       string    `json:"name"`
	Title      string    `json:"title"`
	Event      string    `json:"event"`
	State      Checks    `json:"state"`
	URL        string    `json:"url"`
	Started    time.Time `json:"started"`
	Ended      time.Time `json:"ended,omitzero"`
}

// Issue is an open issue about a vulnerability.
type Issue struct {
	Repository string    `json:"repository"`
	Number     int       `json:"number"`
	Title      string    `json:"title"`
	URL        string    `json:"url"`
	Created    time.Time `json:"created"`
}

const (
	atOnce       = 8
	maxWorkflows = 30
	branches     = "mendwire/" // how the branches of Mendwire start
)

// ask reads what is open on GitHub. What cannot be read is a problem in the
// result, and the rest is still there.
func ask(ctx context.Context, keys *access.Keys, cfg config.Config) Hub {
	type part struct {
		pulls   []Pull
		problem string
	}
	parts := make([]part, len(cfg.Repositories))
	_ = parallel.Run(ctx, len(parts), atOnce, func(ctx context.Context, i int) error {
		name := cfg.Repositories[i].Name
		pulls, err := pullsOf(ctx, client(ctx, keys, name), name)
		parts[i].pulls = pulls
		if err != nil {
			parts[i].problem = fmt.Sprintf("%s: %v", name, err)
		}
		return nil
	})
	hub := Hub{Repositories: len(parts), Pulls: []Pull{}, Workflows: []Workflow{}, Issues: []Issue{}, Problems: []string{}}
	for _, part := range parts {
		hub.Pulls = append(hub.Pulls, part.pulls...)
		if part.problem != "" {
			hub.Problems = append(hub.Problems, part.problem)
		}
	}
	slices.SortStableFunc(hub.Pulls, func(a, b Pull) int { return b.Created.Compare(a.Created) })
	if name := cfg.Tracker.Repository; name != "" {
		if err := hub.central(ctx, client(ctx, keys, name), name); err != nil {
			hub.Problems = append(hub.Problems, fmt.Sprintf("%s: %v", name, err))
		}
	}
	hub.Checked = time.Now().UTC()
	return hub
}

func client(ctx context.Context, keys *access.Keys, repository string) *github.Client {
	owner, _, _ := strings.Cut(repository, "/")
	return keys.GitHub(keys.Look(ctx, owner).Token)
}

func pullsOf(ctx context.Context, client *github.Client, repository string) ([]Pull, error) {
	open, err := client.OpenPullRequests(ctx, repository)
	if err != nil {
		return nil, err
	}
	owner, _, _ := strings.Cut(repository, "/")
	var pulls []Pull
	for _, pull := range open {
		// Anybody can give a branch in a fork the same name.
		if !strings.HasPrefix(pull.Head.Ref, branches) || !strings.EqualFold(pull.Head.Label, owner+":"+pull.Head.Ref) {
			continue
		}
		runs, err := client.WorkflowRuns(ctx, repository, pull.Head.SHA)
		if err != nil {
			return pulls, err
		}
		pulls = append(pulls, Pull{
			Repository: repository, Number: pull.Number, Title: pull.Title, URL: link(pull.URL), Draft: pull.Draft,
			Checks: together(runs), Created: pull.CreatedAt,
		})
	}
	return pulls, nil
}

// central reads the workflow runs and the open issues of one repository.
func (h *Hub) central(ctx context.Context, client *github.Client, name string) error {
	issues, err := client.OpenIssues(ctx, name, tracker.IssueLabel)
	if err != nil {
		return err
	}
	for _, issue := range issues {
		h.Issues = append(h.Issues, Issue{name, issue.Number, issue.Title, link(issue.URL), issue.CreatedAt})
	}
	runs, err := client.WorkflowRuns(ctx, name, "")
	if err != nil {
		return err
	}
	for _, run := range runs[:min(len(runs), maxWorkflows)] {
		found := Workflow{
			Repository: name, Name: run.Name, Title: run.Title, Event: run.Event, State: ended(run), URL: link(run.URL), Started: run.StartedAt,
		}
		if found.State != ChecksRunning {
			found.Ended = run.UpdatedAt
		}
		h.Workflows = append(h.Workflows, found)
	}
	return nil
}

// ended says how one workflow run is doing. One that was skipped or cancelled
// says nothing about the code.
func ended(run github.WorkflowRun) Checks {
	switch {
	case run.Status != "completed":
		return ChecksRunning
	case slices.Contains([]string{"failure", "timed_out", "startup_failure", "action_required"}, run.Conclusion):
		return ChecksFailed
	case run.Conclusion == "success":
		return ChecksPassed
	}
	return ChecksNone
}

// together sums up the workflow runs of a commit. The newest run of a workflow
// counts, because a person may have started it again.
func together(runs []github.WorkflowRun) Checks {
	found := map[Checks]bool{}
	seen := map[string]bool{}
	for _, run := range runs {
		if name := run.Path + "\x00" + run.Event; !seen[name] {
			seen[name] = true
			found[ended(run)] = true
		}
	}
	for _, state := range []Checks{ChecksFailed, ChecksRunning, ChecksPassed} {
		if found[state] {
			return state
		}
	}
	return ChecksNone
}

// link keeps only addresses on GitHub. The page makes links from them.
func link(address string) string {
	if !strings.HasPrefix(address, "https://github.com/") {
		return ""
	}
	return address
}
