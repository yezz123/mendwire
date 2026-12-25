package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/gittest"
	"github.com/yezz123/mendwire/internal/scanner"
	"github.com/yezz123/mendwire/internal/workflow"
)

// auditor answers as zizmor, with a few rules of its own that look at the files.
type auditor struct {
	tools
	runs int
	// surprise is what it finds in a file only after a repair.
	surprise string
	fails    bool // after a repair
	// unreadable is a repaired file that it cannot read. It says so only when it is
	// strict, and otherwise leaves the file out, as the real one does.
	unreadable bool
}

func (a *auditor) Run(ctx context.Context, command execx.Command) (string, error) {
	if command.Name != "docker" {
		return a.tools.Run(ctx, command)
	}
	if command.Args[0] == "rm" { // the container of a run that failed
		return "", nil
	}
	a.runs++
	if a.fails && a.runs > 1 {
		return "out of luck", errors.New("exit status 1")
	}
	if a.unreadable && a.runs > 1 {
		if slices.Contains(command.Args, "--strict-collection") {
			return "invalid YAML syntax", errors.New("exit status 1")
		}
		return "", json.NewEncoder(command.Stdout).Encode([]any{})
	}
	mount := command.Args[slices.Index(command.Args, "--mount")+1]
	dir := strings.TrimSuffix(strings.TrimPrefix(mount, `type=bind,"source=`), `",target=/src,readonly`)
	files, err := filepath.Glob(filepath.Join(dir, ".github/workflows/*"))
	if err != nil {
		return "", err
	}
	report := []any{}
	for _, file := range files {
		content, err := os.ReadFile(file)
		if err != nil {
			return "", err
		}
		add := func(rule string, line int) {
			report = append(report, map[string]any{
				"ident": rule, "desc": rule, "url": "https://docs.zizmor.sh/audits/#" + rule, "determinations": map[string]string{"severity": "High"},
				"locations": []any{map[string]any{
					"symbolic": map[string]any{"kind": "Primary", "key": map[string]any{"Local": map[string]string{"verbatim_path": "/src/.github/workflows/" + path.Base(file)}}},
					"concrete": map[string]any{"location": map[string]any{"start_point": map[string]int{"row": line - 1}}},
				}},
			})
		}
		text := string(content)
		if !strings.Contains(text, "permissions:") {
			add(workflow.Permissions, 1)
		}
		for i, line := range strings.Split(text, "\n") {
			if strings.Contains(line, "uses:") && strings.Contains(line, "@v") {
				add(workflow.Unpinned, i+1)
			}
			if strings.Contains(line, "actions/checkout") && !strings.Contains(text, "persist-credentials") {
				add(workflow.Credentials, i+1)
			}
			if strings.Contains(line, "${{ github.head_ref }}") {
				add("template-injection", i+1)
			}
		}
		if a.runs > 1 && a.surprise != "" {
			add(a.surprise, 1)
		}
	}
	return "", json.NewEncoder(command.Stdout).Encode(report)
}

const unsafeWorkflow = `on: push
jobs:
  test:
    steps:
      - uses: actions/checkout@v4
      - run: echo ${{ github.head_ref }}
`

// inspect runs the pipeline on a project with some files.
func inspect(t *testing.T, fake *auditor, files map[string]string, change func(*config.Config)) bundle.Repository {
	t.Helper()
	action := gittest.Repository(t, map[string]string{"action.yml": "name: x\n"})
	gittest.Git(t, action, "tag", "v4")
	got, _ := runWith(t, &fake.tools, func(cfg *config.Config) {
		cfg.Scanners = config.Scanners{Zizmor: true, FixWorkflows: true}
		if change != nil {
			change(cfg)
		}
	}, func(p *Pipeline) {
		p.Runner, p.Scanner = fake, &scanner.Scanner{Runner: fake, Config: p.Config.Scanners}
		clone := p.CloneURL
		p.CloneURL = func(name string) string {
			if name == "actions/checkout" {
				return action
			}
			dir := clone(name)
			for file, text := range files {
				gittest.Write(t, dir, file, text)
			}
			gittest.Commit(t, dir)
			return dir
		}
	})
	return got
}

func TestUnsafeWorkflowsAreRepaired(t *testing.T) {
	t.Parallel()
	got := inspect(t, &auditor{}, map[string]string{
		".github/workflows/ci.yml":      unsafeWorkflow,
		".github/workflows/strange.yml": "on: push\njobs: &a\n  x:\n    steps:\n      - uses: actions/checkout@v4\n",
	}, nil)
	if got.Error != "" || len(got.Workflows.Changes) != 1 {
		t.Fatalf("error %q, workflows %+v", got.Error, got.Workflows)
	}
	change := got.Workflows.Changes[0]
	rules := []string{}
	for _, problem := range change.Problems {
		rules = append(rules, problem.Rule)
	}
	slices.Sort(rules)
	if want := []string{workflow.Credentials, workflow.Permissions, workflow.Unpinned}; change.File != ".github/workflows/ci.yml" || !slices.Equal(rules, want) {
		t.Errorf("change = %+v", change)
	}
	if change.Before != workflow.Sum([]byte(unsafeWorkflow)) || change.Before == change.After {
		t.Errorf("the sums are %s and %s", change.Before, change.After)
	}
	reasons := map[string]string{}
	for _, left := range got.Workflows.Left {
		reasons[left.File+" "+left.Rule] = left.Reason
	}
	if len(reasons) != 4 || !strings.Contains(reasons[".github/workflows/ci.yml template-injection"], "no repair") ||
		!strings.Contains(reasons[".github/workflows/strange.yml "+workflow.Unpinned], "anchors") {
		t.Errorf("left: %v", reasons)
	}
	// The repair is only tried, so an update of the project does not hold it.
	if len(got.Fixes) != 1 || got.Fixes[0].Patch == "" || !slices.Equal(got.Fixes[0].Outcome.Installed, []string{"2.0.0"}) {
		t.Errorf("fixes = %+v", got.Fixes)
	}
	if len(got.Weaknesses.Found) != 7 {
		t.Errorf("found %+v", got.Weaknesses.Found)
	}
}

// Without the option in the central configuration, workflows stay as they are.
// What a project says about itself does not count.
func TestWorkflowsStayWithoutTheOption(t *testing.T) {
	t.Parallel()
	files := map[string]string{
		".github/workflows/ci.yml": unsafeWorkflow,
		"mendwire.yml":             "version: 1\nmode: pull-request\nscanners: {zizmor: true, fix_workflows: true}\n",
	}
	for name, change := range map[string]func(*config.Config){
		"off":          func(c *config.Config) { c.Scanners.FixWorkflows = false },
		"only reports": func(c *config.Config) { c.Mode = config.ModeReport },
		"accepted": func(c *config.Config) {
			c.Ignore = accepted(workflow.Unpinned, workflow.Credentials, workflow.Permissions)
		},
		"excluded":   func(c *config.Config) { c.ExcludePaths = []string{".github"} },
		"not severe": func(c *config.Config) { c.FailOn = "critical" },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fake := &auditor{}
			got := inspect(t, fake, files, change)
			if got.Error != "" || len(got.Workflows.Changes) != 0 || fake.runs != 1 {
				t.Errorf("error %q, workflows %+v, zizmor ran %d times", got.Error, got.Workflows, fake.runs)
			}
		})
	}
}

func accepted(rules ...string) []config.Ignore {
	var entries []config.Ignore
	for _, rule := range rules {
		entries = append(entries, config.Ignore{ID: "zizmor/" + rule, Reason: "ours"})
	}
	return entries
}

func TestARepairThatDoesNotHelpIsNotProposed(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		fake   *auditor
		reason string
	}{
		"it brings in something new": {&auditor{surprise: "cache-poisoning"}, "zizmor finds something new after the repair: cache-poisoning"},
		"the problem is still there": {&auditor{surprise: workflow.Unpinned}, "still finds the problem"},
		"nobody could check":         {&auditor{fails: true}, "could not be checked: zizmor could not run"},
		"the file was not read":      {&auditor{unreadable: true}, "invalid YAML syntax"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := inspect(t, tt.fake, map[string]string{".github/workflows/ci.yml": unsafeWorkflow}, nil)
			if got.Error != "" || len(got.Workflows.Changes) != 0 || len(got.Workflows.Left) != 4 {
				t.Fatalf("error %q, workflows %+v", got.Error, got.Workflows)
			}
			if last := got.Workflows.Left[3]; !strings.Contains(last.Reason, tt.reason) {
				t.Errorf("reason = %q", last.Reason)
			}
			if len(got.Fixes) != 1 || got.Fixes[0].Patch == "" {
				t.Errorf("fixes = %+v", got.Fixes)
			}
		})
	}
}
