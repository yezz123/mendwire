package pipeline

import (
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/fix"
	"github.com/yezz123/mendwire/internal/gittest"
	"github.com/yezz123/mendwire/internal/scan"
	"github.com/yezz123/mendwire/internal/source"
	"github.com/yezz123/mendwire/internal/triage"
)

func TestAgentAdaptsTheCode(t *testing.T) {
	t.Parallel()
	fake := &tools{claude: func(dir string) (string, error) {
		gittest.Write(t, dir, "code.txt", "uses ui 2\n")
		return `{"subtype":"success","result":"Moved to the new API.","total_cost_usd":0.25}`, nil
	}}
	got, dir := run(t, fake, func(cfg *config.Config) { cfg.Repositories[0].Test = []string{needsNewCode} })
	fixed := got.Fixes[0]
	if fixed.Tests.After != bundle.TestsPassed || fixed.Agent == nil || fixed.Agent.CostUSD != 0.25 || fixed.Agent.Summary != "Moved to the new API." {
		t.Fatalf("fix = %+v, agent = %+v", fixed, fixed.Agent)
	}
	if text := patch(t, dir, fixed); !strings.Contains(text, "+uses ui 2") || !strings.Contains(text, "2.0.0") || strings.Contains(text, "leftover") {
		t.Errorf("patch:\n%s", text)
	}
	if !strings.Contains(fake.prompts[0], "ui 2 has no foo()") {
		t.Errorf("the agent did not see the failure:\n%s", fake.prompts[0])
	}
}

// People have to review what the agent wrote, so the result says whether any of
// it is in the patch.
func TestTheResultSaysWhatTheAgentChanged(t *testing.T) {
	t.Parallel()
	type attempt struct {
		edit   func(t *testing.T, dir string)
		answer string // empty means that the money runs out
	}
	idle := func(*testing.T, string) {}
	helps := attempt{func(t *testing.T, dir string) { gittest.Write(t, dir, "code.txt", "uses ui 2\n") }, "Uses version 2."}
	helper := attempt{func(t *testing.T, dir string) { gittest.Write(t, dir, "helper.txt", "foo\n") }, "Added a helper."}
	undone := attempt{func(t *testing.T, dir string) {
		if err := os.Remove(filepath.Join(dir, "helper.txt")); err != nil {
			t.Error(err)
		}
	}, "The helper did not help."}
	relock := attempt{func(t *testing.T, dir string) { gittest.Write(t, dir, "package-lock.json", lock("1.5.0")) }, "Changed the lockfile."}
	const said = "The agent's last attempt failed: it changed nothing, and said: Found nothing."
	tests := []struct {
		name     string
		attempts []attempt
		changed  bool
		summary  string
		problem  string
	}{
		{"one attempt", []attempt{helps}, true, "Uses version 2.", ""},
		{"two that are kept", []attempt{helper, helps}, true, "Added a helper.\nUses version 2.", ""},
		{"a second one without a change", []attempt{helper, {idle, "Found nothing."}}, true, "Added a helper.", said},
		{"a second one that fails", []attempt{helper, {idle, ""}}, true, "Added a helper.", "The agent's last attempt failed: "},
		{"a second one that undoes the first", []attempt{helper, undone}, false, "", ""},
		{"no change at all", []attempt{{idle, "Found nothing."}}, false, "", said},
		{"a change that does not last", []attempt{relock}, false, "", "failed: nothing was left of its change"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			asked := 0
			fake := &tools{claude: func(dir string) (string, error) {
				current := tt.attempts[asked]
				asked++
				current.edit(t, dir)
				if current.answer == "" {
					return `{"subtype":"error_max_budget_usd","total_cost_usd":0.5}`, nil
				}
				return `{"subtype":"success","result":"` + current.answer + `","total_cost_usd":0.1}`, nil
			}}
			got, dir := run(t, fake, func(cfg *config.Config) { cfg.Repositories[0].Test = []string{needsNewCode} })
			fixed := got.Fixes[0]
			if fixed.Agent.Attempts != len(tt.attempts) || fixed.Agent.Changed != tt.changed || fixed.Agent.Summary != tt.summary {
				t.Errorf("agent = %+v", fixed.Agent)
			}
			if text := patch(t, dir, fixed); strings.Contains(text, "+foo") != strings.HasPrefix(tt.summary, "Added a helper.") {
				t.Errorf("patch:\n%s", text)
			}
			var page strings.Builder
			if err := Summary(&page, config.Default(), bundle.Bundle{Repositories: []bundle.Repository{got}}); err != nil {
				t.Fatal(err)
			}
			if text := page.String(); strings.Contains(text, "fixed, with changes by the agent") != tt.changed ||
				!strings.Contains(text, tt.problem) || strings.Contains(text, "failed: ") != (tt.problem != "") {
				t.Errorf("the summary is wrong about the agent:\n%s", page.String())
			}
		})
	}
}

func TestTheAgentLeavesOldFailuresAlone(t *testing.T) {
	t.Parallel()
	fake := &tools{claude: func(string) (string, error) {
		return `{"subtype":"success","result":"Done.","total_cost_usd":0.1}`, nil
	}}
	got, _ := run(t, fake, func(cfg *config.Config) { cfg.Repositories[0].Test = []string{"false"} })
	if len(fake.prompts) != 0 || len(got.Fixes) != 1 || got.Fixes[0].Tests.Before != bundle.TestsFailed || got.Fixes[0].Patch == "" {
		t.Errorf("the agent started %d times, fixes = %+v", len(fake.prompts), got.Fixes)
	}
}

// An agent can make the tests pass by taking a part of the update back, or break
// what worked. The update without its work is worth more.
func TestTheUpdateStandsWhenTheAgentDoesNotHelp(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		before string // what npm cannot update
		test   string
		edits  map[string]string
		status fix.Status
		tests  bundle.TestStatus
	}{
		"it takes a part back":     {"", needsNewCode, map[string]string{"code.txt": "uses ui 2\n", "web/pinned": ""}, fix.StatusFixed, bundle.TestsFailed},
		"it breaks the tests":      {"web/pinned", "! grep -q broken code.txt", map[string]string{"code.txt": "broken\n"}, fix.StatusPartial, bundle.TestsPassed},
		"it misses what is pinned": {"pinned", alwaysPasses, map[string]string{"code.txt": "uses ui 2\n"}, fix.StatusFailed, bundle.TestsSkipped},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fake := &tools{
				npm: func(dir string) (string, error) {
					version := "2.0.0"
					if _, err := os.Stat(filepath.Join(dir, "pinned")); err == nil {
						version = "1.0.0"
					}
					gittest.Write(t, dir, "package-lock.json", lock(version))
					return "", nil
				},
				claude: func(dir string) (string, error) {
					for name, text := range tt.edits {
						gittest.Write(t, dir, name, text)
					}
					return `{"subtype":"success","result":"It works now.","total_cost_usd":0.1}`, nil
				},
			}
			got, dir := runWith(t, fake, func(cfg *config.Config) { cfg.Repositories[0].Test = []string{tt.test} }, func(p *Pipeline) {
				origin := p.CloneURL("acme/web")
				if tt.before != "pinned" {
					gittest.Write(t, origin, "web/package-lock.json", lock("1.0.0"))
				}
				if tt.before != "" {
					gittest.Write(t, origin, tt.before, "")
				}
				gittest.Commit(t, origin)
			})
			fixed := got.Fixes[0]
			if fixed.Outcome.Status != tt.status || fixed.Tests.After != tt.tests || (fixed.Patch == "") != (tt.status == fix.StatusFailed) {
				t.Errorf("%s, tests %s, patch %q", fixed.Outcome.Status, fixed.Tests.After, fixed.Patch)
			}
			if record := fixed.Agent; record.Changed || record.Attempts != 1 || !strings.Contains(record.Error, "did not help") {
				t.Errorf("agent = %+v", record)
			}
			if fixed.Patch != "" && strings.Contains(patch(t, dir, fixed), "code.txt") {
				t.Errorf("the patch holds the agent's work:\n%s", patch(t, dir, fixed))
			}
		})
	}
}

// Everybody can read the page of a public repository, and a provider may repeat
// the key that it refuses.
func TestPeopleLearnWhyTheAgentStopped(t *testing.T) {
	t.Parallel()
	key := "sk-ant-api03-" + strings.Repeat("k", 40)
	for name, tt := range map[string]struct {
		change func(*config.Config)
		adjust func(*Pipeline)
		logged int
	}{
		"an update":            {func(cfg *config.Config) { cfg.Repositories[0].Test = []string{needsNewCode} }, nil, 1},
		"an open pull request": {nil, func(p *Pipeline) { openPull(t, p, "failure", nil) }, 1},
		"a workaround": {func(cfg *config.Config) { cfg.Triage.Mode = config.TriageLead }, func(p *Pipeline) {
			p.Engine = &scan.Engine{Sources: []source.Source{unfixed{"CVE-1"}}}
			p.Triager = &triage.Triager{Asker: &reader{}, Budget: triage.NewBudget(5), Now: time.Now}
		}, 0},
		"a question": {func(cfg *config.Config) { cfg.Mode = config.ModeReport }, func(p *Pipeline) {
			p.Triager = &triage.Triager{Asker: &reader{err: errors.New("invalid x-api-key " + key)}, Budget: triage.NewBudget(5), Now: time.Now}
		}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fake := &tools{claude: func(string) (string, error) { return "", errors.New("invalid x-api-key " + key + "\nand more") }}
			var log, page strings.Builder
			got, dir := runWith(t, fake, tt.change, func(p *Pipeline) {
				p.Log = slog.New(slog.NewTextHandler(&log, nil))
				if tt.adjust != nil {
					tt.adjust(p)
				}
			})
			if err := Summary(&page, config.Default(), bundle.Bundle{Repositories: []bundle.Repository{got}}); err != nil {
				t.Fatal(err)
			}
			result, err := os.ReadFile(filepath.Join(dir, "result.json"))
			if err != nil {
				t.Fatal(err)
			}
			for where, text := range map[string]string{"result": string(result), "page": page.String(), "log": log.String()} {
				want := 1
				if where == "log" {
					want = tt.logged
				}
				if strings.Count(text, "invalid x-api-key") != want || strings.Contains(text, key) {
					t.Errorf("the %s has to say %d times that the key is invalid, and must not hold it:\n%s", where, want, text)
				}
			}
		})
	}
}

func TestAgentWorkIsDiscarded(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		edit  func(t *testing.T, dir string)
		error string
	}{
		{"touches CI", func(t *testing.T, dir string) { gittest.Write(t, dir, ".github/workflows/x.yml", "on: push") }, "protected files"},
		{"writes Git settings with Windows line ends", func(t *testing.T, dir string) {
			gittest.Write(t, dir, ".gitattributes", "* text=auto\r\n*.js -diff\r\n")
		}, "protected files"},
		{"leaves a repository without a commit", func(t *testing.T, dir string) { gittest.Git(t, dir, "init", "--quiet", "fixture") }, "does not have a commit checked out"},
		{"adds a large file", func(t *testing.T, dir string) { gittest.Write(t, dir, "data.txt", strings.Repeat("a", 33<<20)) }, "larger than 32 MB"},
		{"undoes the update", func(t *testing.T, dir string) { gittest.Write(t, dir, "package-lock.json", lock("1.0.0")) }, "did not help"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			locked := false
			fake := &tools{claude: func(dir string) (string, error) {
				tt.edit(t, dir)
				locked = true
				return `{"subtype":"success","result":"Done.","total_cost_usd":0.1}`, nil
			}}
			fake.npm = func(dir string) (string, error) {
				if !locked { // the sync after the agent keeps what it finds
					gittest.Write(t, dir, "package-lock.json", lock("2.0.0"))
				}
				return "", nil
			}
			got, dir := run(t, fake, func(cfg *config.Config) { cfg.Repositories[0].Test = []string{needsNewCode} })
			fixed := got.Fixes[0]
			if fixed.Outcome.Status != fix.StatusFixed || fixed.Tests.After != bundle.TestsFailed || fixed.Agent == nil {
				t.Fatalf("fix = %+v", fixed)
			}
			if !strings.Contains(fixed.Agent.Error, tt.error) || fixed.Agent.Attempts != 1 || fixed.Agent.CostUSD != 0.1 || fixed.Agent.Changed {
				t.Errorf("agent = %+v", fixed.Agent)
			}
			if text := patch(t, dir, fixed); !strings.Contains(text, "+"+strings.TrimSpace(lock("2.0.0"))) || strings.Contains(text, ".git") {
				t.Errorf("patch:\n%s", text)
			}
		})
	}
}
