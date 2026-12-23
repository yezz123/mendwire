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
	"github.com/yezz123/mendwire/internal/redact"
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
	runs, err := client.WorkflowRuns(ctx, repository, commit)
	if err != nil || len(runs) == 0 {
		return Result{}, err
	}
	ended, running := latest(runs)
	if len(running) > 0 {
		return Result{Status: Waiting}, nil
	}
	failing, err := failures(ctx, client, repository, ended)
	if err != nil {
		return Result{}, err
	}
	certain := true
	if base != "" && len(failing) > 0 {
		if failing, certain, err = newSince(ctx, client, repository, base, failing); err != nil {
			return Result{}, err
		}
	}
	switch {
	case !certain, len(failing) == 0 && slices.ContainsFunc(ended, undecided):
		return Result{Status: Waiting}, nil
	case len(failing) == 0:
		return Result{Status: Passed}, nil
	}
	return describe(ctx, client, repository, failing), ctx.Err()
}

// describe names the failing jobs and quotes the logs of the first ones.
func describe(ctx context.Context, client *github.Client, repository string, failing []failure) Result {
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
	return result
}

// latest returns the newest run of each workflow that has ended or is held, and
// newer ones that still run.
func latest(runs []github.WorkflowRun) (ended, running []github.WorkflowRun) {
	seen := map[string]bool{}
	for _, run := range runs {
		key := run.Path + "\x00" + run.Event
		switch {
		case seen[key]: // a newer run of the same workflow counts
		case run.Status == "completed" || held(run):
			seen[key] = true
			ended = append(ended, run)
		default:
			running = append(running, run)
		}
	}
	return ended, running
}

// held reports whether a run waits for an approval, which can take weeks. The
// jobs that need none have ended.
func held(run github.WorkflowRun) bool {
	return run.Status == "waiting" || run.Conclusion == "action_required"
}

// undecided reports whether a run says neither that the checks pass nor that they
// fail: it waits for a person, or it was stopped.
func undecided(run github.WorkflowRun) bool {
	return held(run) || slices.Contains([]string{"cancelled", "stale", "startup_failure"}, run.Conclusion)
}

// newSince leaves out the jobs that also fail for the base commit. That is not
// certain while the first run of their workflow goes on there.
func newSince(ctx context.Context, client *github.Client, repository, base string, failing []failure) (fresh []failure, certain bool, err error) {
	runs, err := client.WorkflowRuns(ctx, repository, base)
	if err != nil {
		return nil, false, err
	}
	ended, running := latest(runs)
	before, err := failures(ctx, client, repository, ended)
	if err != nil {
		return nil, false, err
	}
	fresh = slices.DeleteFunc(failing, func(job failure) bool { return slices.ContainsFunc(before, job.same) })
	return fresh, !slices.ContainsFunc(fresh, func(job failure) bool {
		return slices.ContainsFunc(running, job.isIn) && !slices.ContainsFunc(ended, job.isIn)
	}), nil
}

// failure is a failing job of a workflow.
type failure struct {
	github.Job
	workflow string
}

func (f failure) same(other failure) bool {
	return f.workflow == other.workflow && f.Name == other.Name
}

func (f failure) isIn(run github.WorkflowRun) bool { return f.workflow == run.Path }

func failures(ctx context.Context, client *github.Client, repository string, runs []github.WorkflowRun) ([]failure, error) {
	var failed []failure
	for _, run := range runs {
		if !held(run) && run.Conclusion != "failure" && run.Conclusion != "timed_out" {
			continue
		}
		jobs, err := client.Jobs(ctx, repository, run.ID)
		if err != nil {
			return nil, err
		}
		for _, job := range jobs {
			found := failure{job, run.Path}
			// One workflow can run for a push and for the pull request.
			if (job.Conclusion == "failure" || job.Conclusion == "timed_out") && !slices.ContainsFunc(failed, found.same) {
				failed = append(failed, found)
			}
		}
	}
	return failed, nil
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
	log = redact.Text(strings.TrimSpace(log)) // before cutting, which could split a key
	return strings.ToValidUTF8(log[max(0, len(log)-maxLog):], "")
}
