package ci

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/githubtest"
)

func run(id int64, conclusion string) github.WorkflowRun {
	status := "completed"
	if conclusion == "" {
		status = "in_progress"
	}
	return github.WorkflowRun{ID: id, Path: ".github/workflows/ci.yml", Event: "pull_request", Status: status, Conclusion: conclusion}
}

// nightly turns a run into one of another workflow.
func nightly(run github.WorkflowRun) github.WorkflowRun {
	run.Path, run.Event = ".github/workflows/nightly.yml", "schedule"
	return run
}

// approval turns a run into one that waits for a person.
func approval(run github.WorkflowRun) github.WorkflowRun {
	run.Status = "waiting"
	return run
}

func job(id int64, name, conclusion string) github.Job {
	return github.Job{ID: id, Name: name, Conclusion: conclusion, URL: "https://github.test/job/" + name}
}

func TestLook(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		head   []github.WorkflowRun
		base   []github.WorkflowRun
		status Status
		failed string
	}{
		{"nothing ran", nil, nil, None, ""},
		{"still running", []github.WorkflowRun{run(1, "")}, nil, Waiting, ""},
		{"passed", []github.WorkflowRun{run(3, "success")}, nil, Passed, ""},
		{"failed", []github.WorkflowRun{run(1, "failure")}, nil, Failed, "lint test"},
		{"passed the second time", []github.WorkflowRun{run(3, "success"), run(1, "failure")}, nil, Passed, ""},
		{"one job failed before", []github.WorkflowRun{run(1, "failure")}, []github.WorkflowRun{run(2, "failure")}, Failed, "test"},
		{"all failed before", []github.WorkflowRun{run(2, "failure")}, []github.WorkflowRun{run(1, "failure")}, Passed, ""},
		{"cancelled", []github.WorkflowRun{run(3, "cancelled")}, nil, Waiting, ""},
		{"cancelled the second time", []github.WorkflowRun{run(3, "cancelled"), run(1, "failure")}, nil, Waiting, ""},
		{"another workflow was cancelled", []github.WorkflowRun{nightly(run(3, "cancelled")), run(1, "failure")}, nil, Failed, "lint test"},
		{"given up by GitHub", []github.WorkflowRun{run(3, "stale")}, nil, Waiting, ""},
		{"never started", []github.WorkflowRun{run(3, "startup_failure")}, nil, Waiting, ""},
		{"had nothing to do", []github.WorkflowRun{run(3, "skipped")}, nil, Passed, ""},
		{"an older run hangs", []github.WorkflowRun{run(3, "success"), run(1, "")}, nil, Passed, ""},
		{"another workflow runs on the base", []github.WorkflowRun{run(1, "failure")}, []github.WorkflowRun{nightly(run(4, "")), run(2, "failure")}, Failed, "test"},
		{"only another workflow runs on the base", []github.WorkflowRun{run(1, "failure")}, []github.WorkflowRun{nightly(run(4, ""))}, Failed, "lint test"},
		{"another workflow failed before", []github.WorkflowRun{run(1, "failure")}, []github.WorkflowRun{nightly(run(2, "failure"))}, Failed, "lint test"},
		{"the workflow runs for the first time on the base", []github.WorkflowRun{run(1, "failure")}, []github.WorkflowRun{run(2, "")}, Waiting, ""},
		{"waits for an approval", []github.WorkflowRun{approval(run(3, ""))}, nil, Waiting, ""},
		{"starts only after an approval", []github.WorkflowRun{run(3, "action_required"), run(1, "failure")}, nil, Waiting, ""},
		{"failed, and waits for an approval", []github.WorkflowRun{approval(run(1, ""))}, nil, Failed, "lint test"},
		{"another workflow waits for an approval", []github.WorkflowRun{nightly(approval(run(3, ""))), run(1, "failure")}, nil, Failed, "lint test"},
		{"the base waits for an approval", []github.WorkflowRun{run(1, "failure")}, []github.WorkflowRun{approval(run(2, ""))}, Failed, "test"},
		{"the workflow runs again on the base", []github.WorkflowRun{run(1, "failure")}, []github.WorkflowRun{run(4, ""), run(2, "failure")}, Failed, "test"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			server := githubtest.New(t)
			server.Runs["head"], server.Runs["base"] = tt.head, tt.base
			server.Jobs[1] = []github.Job{job(10, "build", "success"), job(11, "lint", "failure"), job(12, "test", "failure")}
			server.Jobs[2] = []github.Job{job(21, "lint", "failure")}
			server.Logs[12] = "\ufeff2026-12-23T10:00:00.0000000Z start\n2026-12-23T10:00:01.0000000Z \x1b[31mFAILED\x1b[0m ghp_abcdefghijklmnopqrstuvwxyz\r\n" +
				"2026-12-23T10:00:02.0000000Z ##[error]Process completed with exit code 1.\n2026-12-23T10:00:03.0000000Z Post job cleanup.\n"
			got, err := Look(context.Background(), server.Client(), "acme/web", "head", "base")
			if err != nil || got.Status != tt.status {
				t.Fatalf("status = %v, %v", got.Status, err)
			}
			var names []string
			for _, check := range got.Failed {
				names = append(names, check.Name)
			}
			if strings.Join(names, " ") != tt.failed {
				t.Errorf("failed = %v", names)
			}
			const want = "CI job \"test\":\nstart\nFAILED [removed]\n##[error]Process completed with exit code 1."
			if tt.status == Failed && got.Log != want { // the log of "lint" cannot be read
				t.Errorf("log = %q", got.Log)
			}
		})
	}
}

// The agent needs the reason, and not the log of every job of a matrix.
func TestOnlyTheFirstLogsAreQuoted(t *testing.T) {
	t.Parallel()
	server := githubtest.New(t)
	server.Runs["head"] = []github.WorkflowRun{run(1, "failure")}
	for i := range int64(maxLogs + 2) {
		server.Jobs[1] = append(server.Jobs[1], job(10+i, fmt.Sprintf("test-%d", i), "failure"))
		server.Logs[10+i] = "It broke.\n"
	}
	got, err := Look(t.Context(), server.Client(), "acme/web", "head", "")
	if quoted := strings.Count(got.Log, "It broke."); err != nil || len(got.Failed) != maxLogs+2 || quoted != maxLogs {
		t.Errorf("%d failed jobs and %d logs, %v", len(got.Failed), quoted, err)
	}
}
