package pipeline

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/fix"
	"github.com/yezz123/mendwire/internal/githubtest"
	"github.com/yezz123/mendwire/internal/gittest"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/scan"
	"github.com/yezz123/mendwire/internal/source"
	"github.com/yezz123/mendwire/internal/triage"
)

// unfixed lists vulnerabilities of ui for which there is no update yet. Other
// names can follow after a space.
type unfixed []string

func (unfixed) Name() string { return "unfixed" }

func (u unfixed) Find(_ context.Context, components []model.Component) (source.Result, error) {
	var result source.Result
	for _, text := range u {
		names := strings.Fields(text)
		advisory := model.Advisory{ID: names[0], Aliases: names[1:], Severity: model.SeverityHigh}
		result.Matches = append(result.Matches, source.Match{Component: components[0], Advisory: advisory})
	}
	return result, nil
}

// mild lists vulnerabilities with a low rating.
type mild []string

func (mild) Name() string { return "mild" }

func (m mild) Find(ctx context.Context, components []model.Component) (source.Result, error) {
	result, err := unfixed(m).Find(ctx, components)
	for i := range result.Matches {
		result.Matches[i].Advisory.Severity = model.SeverityLow
	}
	return result, err
}

func runWorkaround(t *testing.T, fake *tools, feed source.Source, memory *Memory, change func(*config.Config), hub *githubtest.Server) (bundle.Repository, string) {
	t.Helper()
	return runWith(t, fake, func(cfg *config.Config) {
		cfg.Triage.Mode = config.TriageLead
		// The change must keep the first line, or the project breaks.
		cfg.Repositories[0].Test = []string{"echo junk > leftover.txt", "grep -q 'uses ui 1' code.txt || { echo 'ui is gone'; exit 1; }"}
		if change != nil {
			change(cfg)
		}
	}, func(p *Pipeline) {
		p.Engine = &scan.Engine{Sources: []source.Source{feed}}
		p.Triager = &triage.Triager{Asker: &reader{}, Budget: triage.NewBudget(5), Now: time.Now}
		p.Memory = memory
		if hub != nil {
			p.GitHub = hub.Client()
		}
	})
}

func claudeWrites(t *testing.T, name, text string) *tools {
	t.Helper()
	return &tools{claude: func(dir string) (string, error) {
		gittest.Write(t, dir, name, text)
		return `{"subtype":"success","result":"Added a check.","total_cost_usd":0.25}`, nil
	}}
}

const goodWorkaround = "uses ui 1\n# Temporary workaround for CVE-1. Remove it after the update of ui.\ncheck()\n"

// olderFix is a vulnerability that only an older version of ui has a fix for.
type olderFix struct{ unfixed }

func (o olderFix) Find(ctx context.Context, components []model.Component) (source.Result, error) {
	result, err := o.unfixed.Find(ctx, components)
	for i := range result.Matches {
		result.Matches[i].Fixed = "0.9.0"
	}
	return result, err
}

func TestWorkaroundWhenOnlyAnOlderVersionHasAFix(t *testing.T) {
	t.Parallel()
	got, _ := runWorkaround(t, claudeWrites(t, "code.txt", goodWorkaround), olderFix{unfixed{"CVE-1"}}, LoadMemory(""), nil, nil)
	if len(got.Fixes) != 1 || !got.Fixes[0].Plan.Workaround || got.Fixes[0].Outcome.Status != fix.StatusWorkaround {
		t.Errorf("fixes = %+v", got.Fixes)
	}
}

func TestWorkaroundWithoutAnUpdate(t *testing.T) {
	t.Parallel()
	fake := claudeWrites(t, "code.txt", goodWorkaround)
	got, dir := runWorkaround(t, fake, unfixed{"CVE-1"}, LoadMemory(""), nil, nil)
	if len(got.Fixes) != 1 {
		t.Fatalf("result = %+v", got)
	}
	made := got.Fixes[0]
	if !made.Plan.Workaround || made.Outcome.Status != fix.StatusWorkaround || made.Tests.After != bundle.TestsPassed || len(made.Outcome.Resolved) != 0 || made.Agent.CostUSD != 0.25 {
		t.Errorf("workaround = %+v", made)
	}
	if !made.Agent.Changed || made.Agent.Summary != "Added a check." {
		t.Errorf("agent = %+v", made.Agent)
	}
	if text := patch(t, dir, made); !strings.Contains(text, "+check()") || strings.Contains(text, "leftover") {
		t.Errorf("patch:\n%s", text)
	}
	if !strings.Contains(fake.prompts[0], "The page renders ui for everyone.") {
		t.Errorf("the agent does not know how the project is affected:\n%s", fake.prompts[0])
	}
}

func TestWorkaroundWhenTheUpdateFails(t *testing.T) {
	t.Parallel()
	fake := claudeWrites(t, "code.txt", strings.ReplaceAll(goodWorkaround, "CVE-1", "CVE-ui"))
	fake.npm = func(string) (string, error) { return "", errors.New("no such version") }
	got, _ := runWorkaround(t, fake, sources{}, LoadMemory(""), func(cfg *config.Config) { cfg.Limits.AgentRuns = 5 }, nil)
	if len(got.Fixes) != 2 || got.Fixes[0].Patch != "" || !got.Fixes[1].Plan.Workaround || got.Fixes[1].Patch == "" {
		t.Errorf("fixes = %+v", got.Fixes)
	}
}

// fleeting knows the vulnerability only in the first scan.
type fleeting struct {
	sources
	later error // what it says from then on
	asked int
}

func (f *fleeting) Find(ctx context.Context, components []model.Component) (source.Result, error) {
	if f.asked++; f.asked > 1 {
		return source.Result{}, f.later
	}
	return f.sources.Find(ctx, components)
}

func TestNoWorkaroundWithoutAFailedUpdate(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		later  error
		status fix.Status
		detail string
	}{
		"nobody knows whether the update works": {errors.New("503 Service Unavailable"), fix.StatusUnknown, "503 Service Unavailable"},
		"the vulnerability is gone":             {nil, fix.StatusFixed, "the update changed no file"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fake := claudeWrites(t, "code.txt", strings.ReplaceAll(goodWorkaround, "CVE-1", "CVE-ui"))
			fake.npm = func(string) (string, error) { return "", nil }
			got, _ := runWorkaround(t, fake, &fleeting{later: tt.later}, LoadMemory(""), nil, nil)
			if len(got.Fixes) != 1 || len(fake.prompts) != 0 {
				t.Fatalf("the agent ran %d times, fixes = %+v", len(fake.prompts), got.Fixes)
			}
			if made := got.Fixes[0].Outcome; made.Status != tt.status || !strings.Contains(made.Detail, tt.detail) {
				t.Errorf("outcome = %+v", made)
			}
		})
	}
}

func TestWorkaroundsFollowTheRules(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		file, text, problem string
		runs                int
	}{
		"breaks the tests":     {"code.txt", "# CVE-1\n", "the tests fail with the workaround", 2},
		"no comment":           {"code.txt", "uses ui 1\ncheck()\n", "no comment that names CVE-1", 1},
		"a lock file":          {"package-lock.json", lock("9.9.9") + "CVE-1", "must not touch: package-lock.json", 1},
		"Windows line ends":    {"package-lock.json", "CVE-1\r\n", "must not touch: package-lock.json", 1},
		"a manifest":           {"sub/package.json", `{"x":"CVE-1"}`, "must not touch: sub/package.json", 1},
		"a workflow":           {".github/workflows/x.yml", "# CVE-1", "must not touch: .github/workflows/x.yml", 1},
		"nothing to change":    {"code.txt", "uses ui 1\n", "found no safe workaround", 1},
		"the agent's settings": {"CLAUDE.md", "CVE-1", "must not touch: CLAUDE.md", 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fake := claudeWrites(t, tt.file, tt.text)
			ran := filepath.Join(t.TempDir(), "ran")
			got, dir := runWorkaround(t, fake, unfixed{"CVE-1"}, LoadMemory(""), func(cfg *config.Config) {
				cfg.Repositories[0].Test = append(cfg.Repositories[0].Test, "echo x >> '"+ran+"'")
			}, nil)
			tests, err := os.ReadFile(ran)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(tt.problem, "must not touch") && string(tests) != "x\n" {
				t.Errorf("the tests ran with a change that is not allowed: %q", tests)
			}
			if left, _ := filepath.Glob(filepath.Join(dir, "*.patch")); len(left) != 0 {
				t.Errorf("a refused patch was kept: %v", left)
			}
			made := got.Fixes[0]
			if made.Patch != "" || made.Outcome.Status != fix.StatusFailed || !strings.Contains(made.Outcome.Detail, tt.problem) || len(fake.prompts) != tt.runs {
				t.Errorf("after %d runs: %+v", len(fake.prompts), made)
			}
		})
	}
}

// What is wrong with a change is the reason to propose none. It is no error of
// the project.
func TestAWorkaroundThatCannotBeSaved(t *testing.T) {
	t.Parallel()
	repository := &tools{claude: func(dir string) (string, error) {
		gittest.Git(t, dir, "init", "--quiet", "fixture")
		return `{"subtype":"success","result":"Added a check.","total_cost_usd":0.25}`, nil
	}}
	full := claudeWrites(t, "code.txt", goodWorkaround)
	full.fails = func(git execx.Command) bool {
		return slices.ContainsFunc(git.Args, func(argument string) bool { return strings.HasPrefix(argument, "--output=") })
	}
	for name, tt := range map[string]struct {
		fake    *tools
		problem string
	}{
		"a repository without a commit": {repository, "does not have a commit checked out"},
		"a full disk":                   {full, "out of luck"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, dir := runWorkaround(t, tt.fake, unfixed{"CVE-1"}, LoadMemory(""), nil, nil)
			if got.Error != "" || len(got.Fixes) != 1 {
				t.Fatalf("error = %q, fixes = %+v", got.Error, got.Fixes)
			}
			made := got.Fixes[0]
			if made.Patch != "" || made.Outcome.Status != fix.StatusFailed || !strings.Contains(made.Outcome.Detail, tt.problem) || made.Agent.CostUSD != 0.25 {
				t.Errorf("workaround = %+v, agent = %+v", made, made.Agent)
			}
			if left, _ := filepath.Glob(filepath.Join(dir, "*.patch")); len(left) != 0 {
				t.Errorf("a refused patch was kept: %v", left)
			}
		})
	}
}

func TestNoWorkaround(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(*config.Config){
		"when triage does not lead": func(cfg *config.Config) { cfg.Triage.Mode = config.TriageSuggest },
		"when the agent is off":     func(cfg *config.Config) { cfg.Agent.Enabled = false },
		"without tests":             func(cfg *config.Config) { cfg.Repositories[0].Test = nil },
		"in report mode":            func(cfg *config.Config) { cfg.Mode = config.ModeReport },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fake := claudeWrites(t, "code.txt", goodWorkaround)
			got, _ := runWorkaround(t, fake, unfixed{"CVE-1"}, LoadMemory(""), change, nil)
			if len(got.Fixes) != 0 || len(fake.prompts) != 0 {
				t.Errorf("fixes = %+v", got.Fixes)
			}
		})
	}
	// One that is not dangerous can wait for its update.
	fake := claudeWrites(t, "code.txt", goodWorkaround)
	if got, _ := runWorkaround(t, fake, mild{"CVE-1"}, LoadMemory(""), func(cfg *config.Config) { cfg.FailOn = "low" }, nil); len(got.Fixes) != 0 || len(fake.prompts) != 0 {
		t.Errorf("fixes = %+v", got.Fixes)
	}
	// An update that works is better than any workaround.
	got, _ := runWorkaround(t, fake, fakeSource{}, LoadMemory(""), nil, nil)
	if slices.ContainsFunc(got.Fixes, func(item bundle.Fix) bool { return item.Plan.Workaround }) || len(fake.prompts) != 0 {
		t.Errorf("fixes = %+v", got.Fixes)
	}
}

func TestAWorkaroundIsNotMadeAgainForACVENumber(t *testing.T) {
	t.Parallel()
	for private, skipped := range map[bool]string{false: "less than 30 days ago", true: "less than a week ago"} {
		hub, memory := githubtest.New(t), LoadMemory("")
		hub.Private = private
		fake := claudeWrites(t, "code.txt", strings.ReplaceAll(goodWorkaround, "CVE-1", "GHSA-1"))
		runWorkaround(t, fake, unfixed{"GHSA-1"}, memory, nil, hub)
		got, _ := runWorkaround(t, fake, unfixed{"CVE-1 GHSA-1"}, memory, nil, hub)
		if len(fake.prompts) != 1 || !strings.Contains(got.Fixes[0].Skipped, skipped) {
			t.Errorf("the agent ran %d times, then %+v", len(fake.prompts), got.Fixes)
		}
	}
}

// In a public repository it gets no pull request. In a private one, GitHub can
// refuse it.
func TestAWorkaroundWithoutAPullRequest(t *testing.T) {
	t.Parallel()
	const public = "the agent wrote a workaround less than 30 days ago"
	const refused = "the agent wrote a workaround less than a week ago, but it has no pull request"
	for name, tt := range map[string]struct {
		private bool
		days    int
		skipped string
	}{
		"public, the next day":  {false, 1, public},
		"public, after a week":  {false, 8, public},
		"public, after a month": {false, 31, ""},
		"refused, the next day": {true, 1, refused},
		"refused, after a week": {true, 8, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			hub, path := githubtest.New(t), filepath.Join(t.TempDir(), "memory.json")
			hub.Private = tt.private
			fake := claudeWrites(t, "code.txt", goodWorkaround)
			runWorkaround(t, fake, unfixed{"CVE-1 GHSA-1"}, LoadMemory(path), nil, hub)
			later := LoadMemory(path)
			later.now = func() time.Time { return time.Now().AddDate(0, 0, tt.days) }
			got, _ := runWorkaround(t, fake, unfixed{"CVE-1 GHSA-1"}, later, nil, hub)
			if again := len(fake.prompts) == 2; got.Fixes[0].Skipped != tt.skipped || again != (tt.skipped == "") {
				t.Errorf("the agent ran %d times, then %+v", len(fake.prompts), got.Fixes)
			}
		})
	}
}

func TestAWorkaroundIsNotMadeTwice(t *testing.T) {
	t.Parallel()
	memory := LoadMemory("")
	fake := claudeWrites(t, "code.txt", goodWorkaround)
	for range 2 {
		runWorkaround(t, fake, unfixed{"CVE-1"}, memory, nil, nil)
	}
	got, _ := runWorkaround(t, fake, unfixed{"CVE-1"}, memory, nil, githubtest.New(t))
	if len(fake.prompts) != 1 || !strings.Contains(got.Fixes[0].Skipped, "less than a week ago") {
		t.Errorf("the agent ran %d times, then %+v", len(fake.prompts), got.Fixes)
	}
}
