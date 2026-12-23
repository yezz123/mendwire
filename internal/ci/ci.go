// Package ci reads what a project's own GitHub Actions say about a pull
// request. They often check more than the test commands that Mendwire runs.
package ci

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/triage"
)

// Status sums up the checks of one commit.
type Status int

// Statuses.
const (
	None    Status = iota // nothing ran
	Waiting               // something still runs
	Passed                // nothing fails because of the change
	Failed
)

// Check is a failing job.
type Check struct {
	Name string `json:"name"`
	URL  string `json:"url"`
}

// Result is what the checks say.
type Result struct {
	Status Status
	Failed []Check
	// Log is the end of the logs of the failing jobs. It is outside text, and it
	// is empty when the token may not read them.
	Log string
}

const (
	maxLogs = 3 // of this many jobs
	maxLog  = 6000
)

// Look reads the checks of a commit. A job that also fails for the base commit
// does not count, because the change did not break it.
func Look(ctx context.Context, client *github.Client, repository, commit, base string) (Result, error) {
	failing, status, err := failures(ctx, client, repository, commit)
	if err != nil || status != Failed {
		return Result{Status: status}, err
	}
	if base != "" {
		before, _, err := failures(ctx, client, repository, base)
		if err != nil {
			return Result{}, err
		}
		failing = slices.DeleteFunc(failing, func(job failure) bool {
			return slices.ContainsFunc(before, func(old failure) bool { return old.workflow == job.workflow && old.Name == job.Name })
		})
	}
	if len(failing) == 0 {
		return Result{Status: Passed}, nil
	}
	result := Result{Status: Failed}
	var logs []string
	for i, job := range failing {
		result.Failed = append(result.Failed, Check{job.Name, job.URL})
		if i >= maxLogs {
			continue
		}
		if log, err := client.JobLog(ctx, repository, job.ID); err == nil { // without logs, a person has to look
			logs = append(logs, fmt.Sprintf("CI job %q:\n%s", job.Name, excerpt(log)))
		}
	}
	result.Log = strings.Join(logs, "\n\n")
	return result, ctx.Err()
}

type failure struct {
	github.Job
	workflow string
}

func failures(ctx context.Context, client *github.Client, repository, commit string) ([]failure, Status, error) {
	runs, err := client.WorkflowRuns(ctx, repository, commit)
	if err != nil || len(runs) == 0 {
		return nil, None, err
	}
	var failed []failure
	status := Passed
	seen := map[string]bool{}
	for _, run := range runs {
		if key := run.Path + "\x00" + run.Event; seen[key] {
			continue // a newer run of the same workflow counts
		} else {
			seen[key] = true
		}
		switch {
		case slices.Contains([]string{"queued", "in_progress", "requested", "pending"}, run.Status):
			return nil, Waiting, nil
		case run.Conclusion != "failure" && run.Conclusion != "timed_out":
			continue
		}
		jobs, err := client.Jobs(ctx, repository, run.ID)
		if err != nil {
			return nil, None, err
		}
		for _, job := range jobs {
			if job.Conclusion != "failure" && job.Conclusion != "timed_out" {
				continue
			}
			// One workflow can run for a push and for the pull request.
			if !slices.ContainsFunc(failed, func(f failure) bool { return f.workflow == run.Path && f.Name == job.Name }) {
				failed = append(failed, failure{job, run.Path})
			}
			status = Failed
		}
	}
	return failed, status, nil
}

var (
	stamp  = regexp.MustCompile(`(?m)^\x{FEFF}?\d{4}-\d\d-\d\dT[\d:.]+Z ?`)
	colour = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)
)

// excerpt returns the end of the step that failed. The steps after it only clean
// up.
func excerpt(log string) string {
	log = colour.ReplaceAllString(stamp.ReplaceAllString(strings.ReplaceAll(log, "\r", ""), ""), "")
	end := strings.Index(log, "##[error]Process completed with exit code")
	if end < 0 {
		end = strings.LastIndex(log, "##[error]")
	}
	if end >= 0 {
		if line := strings.IndexByte(log[end:], '\n'); line >= 0 {
			log = log[:end+line]
		}
	}
	log = triage.Redact(strings.TrimSpace(log)) // before cutting, which could split a key
	return strings.ToValidUTF8(log[max(0, len(log)-maxLog):], "")
}
