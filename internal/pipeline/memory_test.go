package pipeline

import (
	"context"
	"errors"
	"iter"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/gittest"
	"github.com/yezz123/mendwire/internal/scan"
	"github.com/yezz123/mendwire/internal/source"
	"github.com/yezz123/mendwire/internal/triage"
)

func TestMemory(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "memory.json")
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	memory := LoadMemory(path)
	memory.now = func() time.Time { return now }
	memory.giveUp("a")
	if err := memory.Save(); err != nil {
		t.Fatal(err)
	}
	for days, want := range map[int]bool{0: true, 6: true, 7: false} {
		later := LoadMemory(path)
		later.now = func() time.Time { return now.AddDate(0, 0, days) }
		if got := later.gaveUp("a"); got != want || later.gaveUp("b") {
			t.Errorf("after %d days: %v, want %v", days, got, want)
		}
	}
	for _, damaged := range []string{"", "[]", "null"} {
		if err := os.WriteFile(path, []byte(damaged), 0o600); err != nil {
			t.Fatal(err)
		}
		LoadMemory(path).giveUp("a") // must not panic
	}
}

func TestOldEntriesAreNotSaved(t *testing.T) {
	t.Parallel()
	path, now := filepath.Join(t.TempDir(), "memory.json"), time.Now()
	memory := LoadMemory(path)
	at := func(age time.Duration) func() time.Time { return func() time.Time { return now.Add(-age) } }
	for key, left := range map[string]time.Duration{"old": 0, "recent": time.Hour} {
		memory.now = at(retryAfter - left)
		memory.giveUp(key)
		memory.now = at(triage.MaxAge - left)
		memory.keepWorkaround(key)
		memory.SaveAnswer(key, triage.Answer{Asked: memory.now()})
	}
	memory.now = at(0)
	if err := memory.Save(); err != nil {
		t.Fatal(err)
	}
	saved := LoadMemory(path).state
	for name, keys := range map[string]iter.Seq[string]{
		"failures": maps.Keys(saved.Failed), "workarounds": maps.Keys(saved.Workarounds), "answers": maps.Keys(saved.Answers),
	} {
		if got := slices.Collect(keys); !slices.Equal(got, []string{"recent"}) {
			t.Errorf("saved %s: %v", name, got)
		}
	}
}

// The tests of the projects run before the memory is saved.
func TestMemoryDoesNotFollowALink(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	gittest.Write(t, dir, "other", "mine")
	path := filepath.Join(dir, "memory.json")
	if err := os.Symlink("other", path); err != nil {
		t.Skip(err)
	}
	if err := LoadMemory(path).Save(); err != nil {
		t.Fatal(err)
	}
	other, err := os.ReadFile(filepath.Join(dir, "other"))
	if err != nil || string(other) != "mine" {
		t.Errorf("the other file holds %q, %v", other, err)
	}
	if saved, err := os.Lstat(path); err != nil || saved.Mode() != 0o600 {
		t.Errorf("saved as %v, %v", saved, err)
	}
}

// The agent rests after a failure. A model that is down did not fail, so the
// next run asks it again.
func TestTheAgentDoesNotRepeatAFailure(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, reply string
		asked       int
	}{
		{"out of budget", `{"subtype":"error_max_budget_usd","total_cost_usd":0.5}`, 1},
		{"the model is down", `{"subtype":"success","is_error":true,"result":"API Error: 529","total_cost_usd":0}`, 2},
	} {
		for kind, feed := range map[string]source.Source{"update": fakeSource{}, "workaround": unfixed{"CVE-1"}} {
			t.Run(tt.name+" for "+kind, func(t *testing.T) {
				t.Parallel()
				memory := LoadMemory("")
				fake := &tools{claude: func(string) (string, error) { return tt.reply, nil }}
				for range 2 {
					runWith(t, fake, func(cfg *config.Config) {
						cfg.Triage.Mode, cfg.Repositories[0].Test = config.TriageLead, []string{needsNewCode}
					}, func(p *Pipeline) {
						p.Engine = &scan.Engine{Sources: []source.Source{feed}}
						p.Triager = &triage.Triager{Asker: &reader{}, Budget: triage.NewBudget(5), Now: time.Now}
						p.Memory = memory
					})
				}
				if len(fake.prompts) != tt.asked {
					t.Errorf("the agent ran %d times, want %d", len(fake.prompts), tt.asked)
				}
			})
		}
	}
}

// Everything that a run does for a project shares this limit, because each start
// of the agent costs money.
func TestTheAgentStartsOnlySoOften(t *testing.T) {
	t.Parallel()
	for name, feed := range map[string]source.Source{"updates": sources{}, "workarounds": unfixed{"CVE-1", "CVE-2"}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fake := claudeWrites(t, "code.txt", "broken\n# CVE-1 CVE-2\n")
			fake.npm = func(dir string) (string, error) {
				gittest.Write(t, dir, "package-lock.json", lockBoth("2.0.0"))
				return "", nil
			}
			got, _ := runWith(t, fake, func(cfg *config.Config) {
				cfg.FailOn, cfg.Triage.Mode = "medium", config.TriageLead
				cfg.Repositories[0].Test = []string{`! grep -q '"2' package-lock.json && ! grep -q broken code.txt`}
				cfg.Agent.Attempts, cfg.Limits.AgentRuns = 2, 3
			}, func(p *Pipeline) {
				origin := p.CloneURL("acme/web")
				gittest.Write(t, origin, "package-lock.json", lockBoth("1.0.0"))
				gittest.Commit(t, origin)
				p.Engine = &scan.Engine{Sources: []source.Source{feed}}
				p.Triager = &triage.Triager{Asker: &reader{}, Budget: triage.NewBudget(5), Now: time.Now}
			})
			if len(got.Fixes) != 2 || got.Fixes[0].Agent.Attempts != 2 || got.Fixes[1].Agent.Attempts != 1 || len(fake.prompts) != 3 {
				t.Errorf("the agent started %d times, fixes = %+v", len(fake.prompts), got.Fixes)
			}
		})
	}
}

// The memory is saved after a stopped run, too. The agent did not fail then.
func TestAStoppedRunIsNoFailure(t *testing.T) {
	t.Parallel()
	for name, feed := range map[string]source.Source{"update": fakeSource{}, "workaround": unfixed{"CVE-1"}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx, stop := context.WithCancel(context.Background())
			fake := &tools{claude: func(string) (string, error) { stop(); return "", errors.New("killed") }}
			runWith(t, fake, func(cfg *config.Config) {
				cfg.Triage.Mode, cfg.Repositories[0].Test = config.TriageLead, []string{needsNewCode}
			}, func(p *Pipeline) {
				p.Engine = &scan.Engine{Sources: []source.Source{feed}}
				p.Triager = &triage.Triager{Asker: &reader{}, Budget: triage.NewBudget(5), Now: time.Now}
				p.Memory = LoadMemory("")
				if _, err := p.Run(ctx, t.TempDir()); !errors.Is(err, context.Canceled) {
					t.Errorf("the stopped run ends with %v", err)
				}
			})
			if len(fake.prompts) != 2 {
				t.Errorf("the agent ran %d times, want once in the stopped run and once in the next", len(fake.prompts))
			}
		})
	}
}
