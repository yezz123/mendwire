package pipeline

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/config"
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
