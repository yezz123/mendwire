package pipeline

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/gittest"
	"github.com/yezz123/mendwire/internal/scan"
	"github.com/yezz123/mendwire/internal/source"
	"github.com/yezz123/mendwire/internal/triage"
)

// stoppedAndAgain stops a run after the agent has finished its first piece of work,
// and starts a second run. Between can change something before that. It returns the
// results of the second run, and how often the agent worked in both together.
func stoppedAndAgain(t *testing.T, feed source.Source, text string, prepare func(*Pipeline), between func(*Pipeline)) (bundle.Repository, string, int) {
	t.Helper()
	ctx, stop := context.WithCancel(t.Context())
	path := filepath.Join(t.TempDir(), "memory.json")
	started := 0
	fake := &tools{
		npm: func(dir string) (string, error) {
			gittest.Write(t, dir, "package-lock.json", lockBoth("2.0.0"))
			return "", nil
		},
		claude: func(dir string) (string, error) {
			if started++; started == 2 {
				stop()
				return "", errors.New("killed")
			}
			gittest.Write(t, dir, "code.txt", text)
			return `{"subtype":"success","result":"Changed the code.","total_cost_usd":0.25}`, nil
		},
	}
	got, dir := runWith(t, fake, func(cfg *config.Config) {
		cfg.Triage.Mode, cfg.Repositories[0].Test = config.TriageLead, []string{needsNewCode}
	}, func(p *Pipeline) {
		origin := p.CloneURL("acme/web")
		gittest.Write(t, origin, "package-lock.json", lockBoth("1.0.0"))
		gittest.Commit(t, origin)
		p.Engine = &scan.Engine{Sources: []source.Source{feed}}
		p.Triager = &triage.Triager{Asker: &reader{}, Budget: triage.NewBudget(5), Now: time.Now}
		if prepare != nil {
			prepare(p)
		}
		p.Memory = LoadMemory(path)
		if _, err := p.Run(ctx, t.TempDir()); !errors.Is(err, context.Canceled) {
			t.Fatalf("the stopped run ends with %v", err)
		}
		p.Memory = LoadMemory(path)
		if len(p.Memory.state.Works) != 1 {
			t.Fatalf("the stopped run saved %d changes, want 1", len(p.Memory.state.Works))
		}
		if between != nil {
			between(p)
		}
		t.Cleanup(func() {
			if left := len(LoadMemory(path).state.Works); left != 0 {
				t.Errorf("%d changes are still saved, but they are in the results", left)
			}
		})
	})
	return got, dir, started
}

// What the agent did costs money, so a run that somebody stops must not lose it.
func TestAStoppedRunDoesNotPayTwice(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		feed    source.Source
		text    string
		prepare func(*testing.T, *Pipeline)
	}{
		"for updates":     {fakeSource{}, "uses ui 2\n", nil},
		"for workarounds": {unfixed{"CVE-1", "CVE-2"}, goodWorkaround, nil},
		"for an open pull request": {fakeSource{}, "uses ui 2\n", func(t *testing.T, p *Pipeline) {
			t.Helper()
			openPullWith(t, p, "failure", lockBoth("2.0.0"), nil)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, dir, started := stoppedAndAgain(t, tt.feed, tt.text, func(p *Pipeline) {
				if tt.prepare != nil {
					tt.prepare(t, p)
				}
			}, nil)
			if started != 3 || len(got.Fixes) != 2 {
				t.Fatalf("the agent started %d times, want 3: %+v", started, got.Fixes)
			}
			again := got.Fixes[0]
			if again.Agent == nil || !again.Agent.Changed || again.Agent.CostUSD != 0 || again.Agent.Summary != "Changed the code." || again.Tests.After != bundle.TestsPassed {
				t.Errorf("the change of the first run is now %+v, agent %+v", again, again.Agent)
			}
			if text := patch(t, dir, again); !strings.Contains(text, "code.txt") {
				t.Errorf("the change is not in the patch:\n%s", text)
			}
			if other := got.Fixes[1].Agent; other == nil || other.CostUSD != 0.25 {
				t.Errorf("the other work = %+v", other)
			}
		})
	}
}

// The file of the memory can be old, damaged or changed by somebody, so a saved
// change passes the same checks as a new one.
func TestASavedChangeIsCheckedAgain(t *testing.T) {
	t.Parallel()
	replace := func(patch string) func(*testing.T, *Pipeline) {
		return func(_ *testing.T, p *Pipeline) {
			for key, saved := range p.Memory.state.Works {
				saved.Patch = []byte(patch)
				p.Memory.state.Works[key] = saved
			}
		}
	}
	added := func(name, line string) string {
		return "diff --git a/" + name + " b/" + name + "\nnew file mode 100644\n--- /dev/null\n+++ b/" + name + "\n@@ -0,0 +1 @@\n+" + line + "\n"
	}
	for name, change := range map[string]func(*testing.T, *Pipeline){
		"the project moved on": func(t *testing.T, p *Pipeline) {
			t.Helper()
			origin := p.CloneURL("acme/web")
			gittest.Write(t, origin, "new.txt", "new\n")
			gittest.Commit(t, origin)
		},
		"it is no patch":              replace("junk"),
		"it changes a protected file": replace(added(".github/workflows/ci.yml", "on: push")),
		"it does not help":            replace(added("other.txt", "CVE-1")),
	} {
		for kind, work := range map[string]struct {
			feed source.Source
			text string
		}{"update": {fakeSource{}, "uses ui 2\n"}, "workaround": {unfixed{"CVE-1", "CVE-2"}, goodWorkaround}} {
			if name == "it does not help" && kind == "workaround" {
				continue // only people can tell
			}
			t.Run(name+", "+kind, func(t *testing.T) {
				t.Parallel()
				got, dir, started := stoppedAndAgain(t, work.feed, work.text, nil, func(p *Pipeline) { change(t, p) })
				if started != 4 || len(got.Fixes) != 2 {
					t.Fatalf("the agent started %d times, want 4: %+v", started, got.Fixes)
				}
				if first := got.Fixes[0]; first.Agent.CostUSD != 0.25 || !strings.Contains(patch(t, dir, first), "code.txt") {
					t.Errorf("the change is %+v, agent %+v", first, first.Agent)
				}
			})
		}
	}
}
