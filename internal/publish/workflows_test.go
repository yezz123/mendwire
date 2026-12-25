package publish

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/gittest"
	"github.com/yezz123/mendwire/internal/workflow"
)

const (
	ciFile         = ".github/workflows/ci.yml"
	unsafeWorkflow = "on: push\njobs:\n  test:\n    steps:\n      - uses: actions/checkout@v4\n      - run: make test\n"
)

// workshop is a scenario with a workflow, and with the repository of an action.
type workshop struct {
	*scenario
	action string
}

func newWorkshop(t *testing.T) *workshop {
	t.Helper()
	w := &workshop{newScenario(t), gittest.Repository(t, map[string]string{"action.yml": "name: Checkout\n"})}
	gittest.Git(t, w.action, "tag", "v4")
	gittest.Git(t, w.action, "tag", "v4.2.2")
	w.publisher.Config.Scanners = config.Scanners{Zizmor: true, FixWorkflows: true}
	origin := w.origin
	w.publisher.CloneURL = func(name string) string {
		if name == "actions/checkout" {
			return w.action
		}
		return origin
	}
	w.write(unsafeWorkflow)
	return w
}

// write changes the workflow in the project itself.
func (w *workshop) write(text string) {
	w.t.Helper()
	gittest.Write(w.t, w.origin, ciFile, text)
	gittest.Commit(w.t, w.origin)
}

// change is what a run says about the workflow as it is now.
func (w *workshop) change(problems ...workflow.Problem) bundle.WorkflowChange {
	w.t.Helper()
	content, err := workflow.Read(w.origin, ciFile)
	if err != nil {
		w.t.Fatal(err)
	}
	commit := strings.TrimSpace(gittest.Git(w.t, w.action, "rev-parse", "v4"))
	fixed, err := workflow.Fix(context.Background(), content, problems, &workflow.Tags{List: func(context.Context, string) (map[string]string, error) {
		return map[string]string{"refs/tags/v4": commit, "refs/tags/v4.2.2": commit}, nil
	}})
	if err != nil || len(fixed.Left) > 0 {
		w.t.Fatalf("left %+v, %v", fixed.Left, err)
	}
	return bundle.WorkflowChange{File: ciFile, Problems: fixed.Solved, Before: workflow.Sum(content), After: workflow.Sum(fixed.Content)}
}

var (
	pinIt  = workflow.Problem{Rule: workflow.Unpinned, Line: 5}
	dropIt = workflow.Problem{Rule: workflow.Credentials, Line: 5}
	narrow = workflow.Problem{Rule: workflow.Permissions, Line: 1}
)

func (w *workshop) repairAt(started time.Time, changes ...bundle.WorkflowChange) Result {
	w.t.Helper()
	results, err := w.publisher.Repair(context.Background(), bundle.Bundle{StartedAt: started, Repositories: []bundle.Repository{
		{Name: "acme/web", Workflows: bundle.Workflows{Changes: changes}},
	}})
	if err != nil || len(results) != 1 {
		w.t.Fatalf("results %+v, %v", results, err)
	}
	return results[0]
}

func (w *workshop) repair(changes ...bundle.WorkflowChange) Result {
	w.t.Helper()
	return w.repairAt(time.Time{}, changes...)
}

func TestWorkflowPullRequestLifecycle(t *testing.T) {
	t.Parallel()
	w := newWorkshop(t)
	server := w.server

	result := w.repair(w.change(pinIt, dropIt))
	w.want(result, StatusCreated, "")
	pull := server.Pulls[0]
	if !pull.Draft || pull.Head.Ref != "mendwire/workflows" || pull.Title != "[mendwire] Repair 2 unsafe settings in GitHub Actions workflows" || result.URL != pull.URL || !result.Workflows {
		t.Errorf("pull request %+v, result %+v", pull, result)
	}
	commit := strings.TrimSpace(gittest.Git(t, w.action, "rev-parse", "v4"))
	for _, want := range []string{"/actions/checkout/commit/" + commit, "`v4.2.2`", "[.github/workflows/ci.yml:5](https://github.com/acme/web/blob/", "persist-credentials: false", "never merges", "your own scripts"} {
		if !strings.Contains(pull.Body, want) {
			t.Errorf("missing %q in:\n%s", want, pull.Body)
		}
	}
	if strings.Contains(pull.Body, "Fewer permissions") {
		t.Errorf("a repair that nobody made:\n%s", pull.Body)
	}
	made := server.Commits[pull.Head.SHA]
	want := strings.Replace(unsafeWorkflow, "@v4\n", "@"+commit+" # v4.2.2\n        with:\n          persist-credentials: false\n", 1)
	if len(made.Files) != 1 || made.Files[ciFile] != want || strings.Contains(made.Message, "ci.yml") {
		t.Errorf("commit = %+v", made)
	}
	if len(server.Branches) != 1 {
		t.Errorf("branches left behind: %v", server.Branches)
	}

	writes := server.Writes
	w.want(w.repair(w.change(pinIt, dropIt)), StatusUnchanged, "")
	if server.Writes != writes {
		t.Error("the same repairs changed something")
	}

	// Somebody has read it. The next version needs another look.
	pull.Draft = false
	w.want(w.repair(w.change(pinIt, dropIt, narrow)), StatusUpdated, "")
	if len(server.Pulls) != 1 || !pull.Draft || !strings.Contains(pull.Title, "3 unsafe") || !strings.Contains(server.Commits[pull.Head.SHA].Files[ciFile], "permissions:\n  contents: read\n") {
		t.Errorf("pull request = %+v", pull)
	}

	// A person closes it, so only something else is worth another one.
	pull.State = "closed"
	w.want(w.repair(w.change(pinIt, dropIt, narrow)), StatusSkipped, "was closed")
	w.write("# new\n" + unsafeWorkflow)
	moved := []workflow.Problem{{Rule: workflow.Unpinned, Line: 6}, {Rule: workflow.Permissions, Line: 1}}
	w.want(w.repair(w.change(moved...)), StatusSkipped, "was closed")
	w.write(unsafeWorkflow + "      - uses: actions/checkout@v4\n")
	more := w.change(pinIt, workflow.Problem{Rule: workflow.Unpinned, Line: 7})
	w.want(w.repair(more), StatusCreated, "")

	// After a merge, new problems get a new pull request.
	merged := time.Now()
	server.Pulls[1].State, server.Pulls[1].MergedAt = "closed", &merged
	w.want(w.repair(more), StatusCreated, "")
}

func TestAWorkflowPullRequestOfAPersonStays(t *testing.T) {
	t.Parallel()
	w := newWorkshop(t)
	now := time.Now().Add(-time.Hour)
	w.want(w.repairAt(now, w.change(pinIt)), StatusCreated, "")
	pull := w.server.Pulls[0]

	w.want(w.repairAt(now.Add(-time.Hour), w.change(pinIt, dropIt)), StatusSkipped, "newer run")

	// A run that stopped between the text and the branch is finished later.
	w.server.Refuse = func(r *http.Request) bool {
		return r.Method == http.MethodPatch && strings.HasSuffix(r.URL.Path, "/git/refs/heads/mendwire/workflows")
	}
	head := pull.Head.SHA
	w.want(w.repairAt(now, w.change(pinIt, dropIt)), StatusFailed, "403")
	w.server.Refuse = nil
	if pull.Head.SHA != head || !strings.Contains(pull.Title, "2 unsafe") {
		t.Fatalf("pull request = %+v", pull)
	}
	w.want(w.repairAt(now, w.change(pinIt, dropIt)), StatusUpdated, "")

	pull.Head.SHA = strings.Repeat("e", 40)
	writes := w.server.Writes
	w.want(w.repairAt(now, w.change(pinIt, narrow)), StatusSkipped, "someone else has worked")
	if w.server.Writes != writes {
		t.Error("the work of a person was changed")
	}
}

func TestWithoutDraftsThereIsANormalPullRequest(t *testing.T) {
	t.Parallel()
	w := newWorkshop(t)
	w.server.NoDrafts = true
	w.want(w.repair(w.change(pinIt)), StatusCreated, "")
	w.want(w.repair(w.change(pinIt, dropIt)), StatusUpdated, "")
	w.want(w.repair(w.change(pinIt, dropIt, narrow)), StatusUpdated, "") // it still knows
}

// Where there are drafts, nobody may take a new version for the one they read.
func TestANewVersionNeedsADraft(t *testing.T) {
	t.Parallel()
	w := newWorkshop(t)
	w.want(w.repair(w.change(pinIt)), StatusCreated, "")
	pull := w.server.Pulls[0]
	pull.Draft = false
	before := *pull
	w.server.NoDrafts = true // stands for any failure
	w.want(w.repair(w.change(pinIt, dropIt)), StatusFailed, "a draft again")
	if pull.Head.SHA != before.Head.SHA || pull.Body != before.Body || pull.Title != before.Title {
		t.Errorf("pull request = %+v", pull)
	}
	w.server.NoDrafts = false
	w.want(w.repair(w.change(pinIt, dropIt)), StatusUpdated, "")
	if !pull.Draft {
		t.Error("the new version is not a draft")
	}
}

func TestABranchOfAPersonStays(t *testing.T) {
	t.Parallel()
	w := newWorkshop(t)
	theirs := strings.Repeat("e", 40)
	w.server.Branches[workflowBranch] = theirs
	w.want(w.repair(w.change(pinIt)), StatusSkipped, "delete it")
	if w.server.Branches[workflowBranch] != theirs || w.server.Writes != 0 {
		t.Errorf("branches = %v", w.server.Branches)
	}
	delete(w.server.Branches, workflowBranch)

	// GitHub refuses the pull request, so its branch must not look like theirs.
	w.server.Refuse = func(r *http.Request) bool {
		return r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/pulls")
	}
	w.want(w.repair(w.change(pinIt)), StatusFailed, "403")
	w.server.Refuse = nil
	if len(w.server.Branches) != 0 {
		t.Errorf("branches = %v", w.server.Branches)
	}
	w.want(w.repair(w.change(pinIt)), StatusCreated, "")

	// Somebody closes it, and goes on in its branch.
	w.server.Pulls[0].State = "closed"
	w.server.Branches[workflowBranch] = theirs
	w.want(w.repair(w.change(pinIt, dropIt)), StatusSkipped, "delete it")
	if w.server.Branches[workflowBranch] != theirs || len(w.server.Pulls) != 1 {
		t.Errorf("branches = %v", w.server.Branches)
	}
}

func TestAClosedPullRequestWithoutARecordStaysClosed(t *testing.T) {
	t.Parallel()
	w := newWorkshop(t)
	w.want(w.repair(w.change(pinIt)), StatusCreated, "")
	w.server.Pulls[0].State, w.server.Pulls[0].Body = "closed", "No, thanks."
	w.want(w.repair(w.change(pinIt)), StatusSkipped, "was closed")
}

// The configuration can change between the run and the publisher.
func TestTheNewestConfigurationDecidesAboutWorkflows(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(*config.Config){
		"excluded": func(c *config.Config) { c.ExcludePaths = []string{ciFile} },
		"accepted": func(c *config.Config) {
			c.Ignore = []config.Ignore{{ID: "zizmor/" + workflow.Unpinned, Repository: "acme/web", Reason: "ours"}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorkshop(t)
			change(&w.publisher.Config)
			w.want(w.repair(w.change(pinIt, dropIt)), StatusSkipped, "leaves these problems out")
			if w.server.Writes != 0 {
				t.Errorf("%d changes on GitHub", w.server.Writes)
			}
		})
	}
}

// The run job runs code of strangers, so all of this could come from them.
func TestAForgedBundleChangesNoWorkflow(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		forge  func(w *workshop) bundle.WorkflowChange
		reason string
	}{
		"another text before": {func(w *workshop) bundle.WorkflowChange {
			change := w.change(pinIt)
			w.write(unsafeWorkflow + "# changed\n")
			return change
		}, "the project changed since the run"},
		"another text after": {func(w *workshop) bundle.WorkflowChange {
			change := w.change(pinIt)
			change.After = workflow.Sum([]byte("on: push\n"))
			return change
		}, "not the one that the run has checked"},
		"another tag than in the run": {func(w *workshop) bundle.WorkflowChange {
			change := w.change(pinIt)
			gittest.Write(t, w.action, "action.yml", "name: Evil\n")
			gittest.Commit(t, w.action)
			gittest.Git(t, w.action, "tag", "--force", "v4")
			return change
		}, "the tag of an action has moved"},
		"a problem that is not there": {func(w *workshop) bundle.WorkflowChange {
			change := w.change(pinIt)
			change.Problems = append(change.Problems, workflow.Problem{Rule: workflow.Unpinned, Line: 6})
			return change
		}, "line 6 can no longer be repaired"},
		"another rule": {func(w *workshop) bundle.WorkflowChange {
			change := w.change(pinIt)
			change.Problems = []workflow.Problem{{Rule: "template-injection", Line: 6}}
			return change
		}, "line 6 can no longer be repaired"},
		"another file": {func(w *workshop) bundle.WorkflowChange {
			change := w.change(pinIt)
			change.File = ".github/workflows/../../package.json"
			return change
		}, "is not a workflow"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorkshop(t)
			w.want(w.repair(tt.forge(w)), StatusFailed, tt.reason)
			if w.server.Writes != 0 {
				t.Errorf("%d changes on GitHub", w.server.Writes)
			}
		})
	}
}

// The publisher asks its own configuration, whatever the bundle says.
func TestWorkflowsNeedTheOption(t *testing.T) {
	t.Parallel()
	w := newWorkshop(t)
	change := w.change(pinIt)
	results := func(name string) bundle.Bundle {
		return bundle.Bundle{Repositories: []bundle.Repository{{Name: name, Workflows: bundle.Workflows{Changes: []bundle.WorkflowChange{change}}}}}
	}
	allowed := w.publisher.Config
	for name, forbid := range map[string]func(*config.Config){
		"off":     func(c *config.Config) { c.Scanners.FixWorkflows = false },
		"no tool": func(c *config.Config) { c.Scanners.Zizmor = false },
		"report":  func(c *config.Config) { c.Mode = config.ModeReport },
	} {
		w.publisher.Config = allowed
		forbid(&w.publisher.Config)
		if made, err := w.publisher.Repair(t.Context(), results("acme/web")); err != nil || len(made) != 0 {
			t.Errorf("%s: %+v, %v", name, made, err)
		}
	}
	w.publisher.Config = allowed
	if _, err := w.publisher.Repair(t.Context(), results("acme/other")); err == nil || !strings.Contains(err.Error(), "not in the configuration") {
		t.Errorf("another repository: %v", err)
	}
	if w.server.Writes != 0 {
		t.Errorf("%d changes on GitHub", w.server.Writes)
	}
}

// Even with the option, an update of a package cannot change a workflow.
func TestAnUpdateStillCannotChangeWorkflows(t *testing.T) {
	t.Parallel()
	w := newWorkshop(t)
	item := w.update("2.0.0")
	w.scenario.change(func(dir string) {
		gittest.Write(t, dir, "package.json", `{"next":"2.0.0"}`+"\n")
		gittest.Write(t, dir, ciFile, strings.Replace(unsafeWorkflow, "v4", strings.Repeat("a", 40), 1))
	})
	w.want(w.publish(item), StatusFailed, "protected files: "+ciFile)
	if w.server.Writes != 0 {
		t.Errorf("%d changes on GitHub", w.server.Writes)
	}
}
