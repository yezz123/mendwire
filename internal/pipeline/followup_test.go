package pipeline

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/fix"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/githubtest"
	"github.com/yezz123/mendwire/internal/marker"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/proposal"
)

// runOpen runs with an open pull request that updates ui to 2.0.0. Its CI ends
// as given.
func runOpen(t *testing.T, fake *tools, conclusion string, change func(*config.Config), record func(*proposal.Record)) (bundle.Repository, string) {
	t.Helper()
	server := githubtest.New(t)
	return runWith(t, fake, change, func(p *Pipeline) {
		p.GitHub = server.Client()
		p.Memory = LoadMemory(filepath.Join(t.TempDir(), "none"))
		origin := p.CloneURL("acme/web")
		git := func(args ...string) string {
			command := exec.Command("git", args...)
			command.Dir = origin
			output, err := command.CombinedOutput()
			if err != nil {
				t.Fatalf("%v: %v\n%s", args, err, output)
			}
			return strings.TrimSpace(string(output))
		}
		base := git("rev-parse", "HEAD")
		git("switch", "--quiet", "--create", "mendwire/npm/ui")
		put(t, origin, "package-lock.json", lock("2.0.0"))
		commit(t, origin)
		head := git("rev-parse", "HEAD")
		git("switch", "--quiet", "main")

		finding := model.Finding{
			Component:    model.Component{Kind: model.KindPackage, Ecosystem: "npm", Name: "ui", Version: "1.0.0", Path: "package-lock.json"},
			FixedVersion: "2.0.0", Advisory: model.Advisory{ID: "CVE-ui", Severity: model.SeverityHigh},
		}
		plan := fix.Plans([]model.Finding{finding})[0]
		saved := proposal.Record{Head: head, Base: base, To: plan.To(), Plan: proposal.ID(plan)}
		if record != nil {
			record(&saved)
		}
		body, err := marker.Append("Text", saved)
		if err != nil {
			t.Fatal(err)
		}
		pull := &github.PullRequest{Number: 1, State: "open", Body: body}
		pull.Head.Ref, pull.Head.SHA = "mendwire/npm/ui", head
		server.Pulls = append(server.Pulls, pull)
		server.Runs[head] = []github.WorkflowRun{{ID: 1, Path: "ci.yml", Status: "completed", Conclusion: conclusion}}
		server.Jobs[1] = []github.Job{{ID: 2, Name: "types", Conclusion: conclusion, URL: "https://github.test/job/2"}}
		server.Logs[2] = "ui 2 has no type Foo\n##[error]Process completed with exit code 1.\n"
	})
}

func TestTheAgentRepairsWhatTheProjectsCIFinds(t *testing.T) {
	t.Parallel()
	fake := &tools{claude: func(dir string) (string, error) {
		if data, _ := os.ReadFile(filepath.Join(dir, "package-lock.json")); !strings.Contains(string(data), "2.0.0") {
			t.Error("the agent does not see the pull request's change")
		}
		put(t, dir, "code.txt", "uses ui 2\n")
		return `{"subtype":"success","result":"Uses the new type.","total_cost_usd":0.2}`, nil
	}}
	got, dir := runOpen(t, fake, "failure", nil, nil)
	fixed := got.Fixes[0]
	if fixed.Skipped != "" || fixed.Patch == "" || fixed.Checks == nil || len(fixed.Checks.Failed) != 1 || fixed.Tests.After != bundle.TestsPassed || len(fixed.Outcome.Resolved) != 1 {
		t.Fatalf("fix = %+v, checks = %+v", fixed, fixed.Checks)
	}
	if text := patch(t, dir, fixed); !strings.Contains(text, "+uses ui 2") || !strings.Contains(text, "2.0.0") {
		t.Errorf("patch:\n%s", text)
	}
	if !strings.Contains(fake.prompts[0], "ui 2 has no type Foo") {
		t.Errorf("the agent did not see the log:\n%s", fake.prompts[0])
	}
}

func TestFailingChecksWithoutARepair(t *testing.T) {
	t.Parallel()
	idle := func(string) (string, error) {
		return `{"subtype":"success","result":"I found nothing.","total_cost_usd":0.1}`, nil
	}
	tests := []struct {
		name   string
		claude func(string) (string, error)
		change func(*config.Config)
		record func(*proposal.Record)
		asked  int
	}{
		{"the agent is off", idle, func(cfg *config.Config) { cfg.Agent.Enabled = false }, nil, 0},
		{"the agent had its attempts", idle, nil, func(r *proposal.Record) { r.Repairs = 2 }, 0},
		{"the agent changes nothing", idle, nil, nil, 1},
		{"the agent breaks the rules", func(dir string) (string, error) {
			put(t, dir, ".github/workflows/ci.yml", "on: push")
			return idle(dir)
		}, nil, nil, 1},
		{"the agent breaks the tests", func(dir string) (string, error) {
			put(t, dir, "code.txt", "broken\n")
			return idle(dir)
		}, func(cfg *config.Config) { cfg.Repositories[0].Test = []string{"! grep -q broken code.txt"} }, nil, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			fake := &tools{claude: tt.claude}
			got, dir := runOpen(t, fake, "failure", tt.change, tt.record)
			fixed := got.Fixes[0]
			if fixed.Patch != "" || fixed.Checks == nil || fixed.Checks.Failed[0].Name != "types" || !strings.Contains(fixed.Skipped, "checks fail") {
				t.Errorf("fix = %+v", fixed)
			}
			if len(fake.prompts) != tt.asked || (fixed.Agent != nil) != (tt.asked > 0) {
				t.Errorf("asked %d times, agent = %+v", len(fake.prompts), fixed.Agent)
			}
			if left, _ := filepath.Glob(filepath.Join(dir, "*.patch")); len(left) != 0 {
				t.Errorf("left behind: %v", left)
			}
		})
	}
}

func TestPassingChecksAreNewsOnlyAfterAFailure(t *testing.T) {
	t.Parallel()
	got, _ := runOpen(t, &tools{}, "success", nil, nil)
	if fixed := got.Fixes[0]; fixed.Checks != nil || fixed.Skipped != "a pull request is open" {
		t.Errorf("fix = %+v", fixed)
	}
	got, _ = runOpen(t, &tools{}, "success", nil, func(r *proposal.Record) { r.Told = r.Head })
	if checks := got.Fixes[0].Checks; checks == nil || len(checks.Failed) != 0 {
		t.Errorf("checks = %+v", checks)
	}
}
