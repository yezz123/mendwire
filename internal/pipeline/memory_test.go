package pipeline

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/config"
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
	if err := memory.Save(path); err != nil {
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

// The tests of the projects run before the memory is saved.
func TestMemoryDoesNotFollowALink(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	put(t, dir, "other", "mine")
	path := filepath.Join(dir, "memory.json")
	if err := os.Symlink("other", path); err != nil {
		t.Skip(err)
	}
	if err := LoadMemory(path).Save(path); err != nil {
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

func TestTheAgentDoesNotRepeatAFailure(t *testing.T) {
	t.Parallel()
	memory := LoadMemory("")
	fake := &tools{claude: func(string) (string, error) { return "", errors.New("out of budget") }}
	change := func(cfg *config.Config) { cfg.Repositories[0].Test = []string{needsNewCode} }
	for range 2 {
		runWith(t, fake, change, func(p *Pipeline) { p.Memory = memory })
	}
	if len(fake.prompts) != 1 {
		t.Errorf("the agent ran %d times", len(fake.prompts))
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
