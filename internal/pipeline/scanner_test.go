package pipeline

import (
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/gittest"
	"github.com/yezz123/mendwire/internal/scanner"
)

// leaks answers as Gitleaks, or fails when it has no report.
type leaks string

func (leaks) Available(string) bool { return true }

func (l leaks) Run(_ context.Context, command execx.Command) (string, error) {
	if l == "" || command.Stdout == nil {
		return "", errors.New("exit status 1")
	}
	_, err := io.WriteString(command.Stdout, string(l))
	return "", err
}

func TestTheAgentCannotSeeFilesWithSecrets(t *testing.T) {
	t.Parallel()
	const report = `[{"RuleID":"private-key","File":"/src/tests/key.txt","StartLine":1},{"RuleID":"generic-api-key","File":"/src/docs/example.md","StartLine":1}]`
	tests := []struct {
		name   string
		report leaks
		asked  bool
		closed []string
		found  int
	}{
		{"excluded files stay closed, accepted ones open", report, true, []string{"tests/key.txt"}, 0},
		{"nothing leaked", "[]", true, nil, 0},
		{"nobody could look", "", false, nil, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			asker := &reader{}
			settings := config.Scanners{Gitleaks: true}
			got := runTriageWith(t, asker, LoadMemory(""), func(c *config.Config) {
				c.Scanners = settings
				c.Mode = config.ModeReport
				c.ExcludePaths = []string{"tests"}
				c.Ignore = []config.Ignore{{ID: "gitleaks/generic-api-key", Path: "docs/**", Reason: "an example"}}
			}, func(p *Pipeline) {
				p.Scanner = &scanner.Scanner{Runner: tt.report, Config: settings}
				clone := p.CloneURL
				p.CloneURL = func(name string) string {
					dir := clone(name)
					gittest.Write(t, dir, "tests/key.txt", "a real key\n")
					gittest.Write(t, dir, "docs/example.md", "an example\n")
					gittest.Commit(t, dir)
					return dir
				}
			})
			if (asker.asked > 0) != tt.asked || !slices.Equal(asker.closed, tt.closed) || len(got.Weaknesses.Found) != tt.found {
				t.Errorf("asked %d times, closed %q, found %+v", asker.asked, asker.closed, got.Weaknesses)
			}
			if waits := strings.Contains(strings.Join(got.Triage.Problems, " "), "the agent did not start"); waits == tt.asked {
				t.Errorf("problems: %q", got.Triage.Problems)
			}
		})
	}
}

func TestTestOutputHidesKeys(t *testing.T) {
	t.Parallel()
	const key = "a1B2a1B2" // the command puts it together, because the output also shows the command
	fake := &tools{claude: func(string) (string, error) { return `{"subtype":"success","result":"I cannot"}`, nil }}
	got, _ := runWith(t, fake, func(c *config.Config) {
		c.Repositories[0].Test = []string{"if grep -q 2.0.0 package-lock.json; then echo token ghp_$(printf 'a1B2%.0s' 1 2 3 4 5 6 7 8 9); exit 1; fi"}
	}, func(*Pipeline) {})
	if len(got.Fixes) != 1 || got.Fixes[0].Tests.After != bundle.TestsFailed || len(fake.prompts) == 0 {
		t.Fatalf("the tests did not fail, or nobody asked the agent: %+v", got.Fixes)
	}
	for _, text := range append(fake.prompts, got.Fixes[0].Tests.Output) {
		if strings.Contains(text, key) || !strings.Contains(text, "token [removed]") {
			t.Errorf("the key is in, or the output is missing from: %s", text)
		}
	}
}

// Without a search for secrets, nobody knows which files the agent must not see.
func TestTheAgentRepairsNothingWithoutASearchForSecrets(t *testing.T) {
	t.Parallel()
	for report, asked := range map[string]int{"": 0, "[]": 1} { // without a report, Gitleaks failed
		fake := claudeWrites(t, "code.txt", "uses ui 2\n")
		got, _ := runWith(t, fake, func(cfg *config.Config) {
			cfg.Scanners.Gitleaks, cfg.Repositories[0].Test = true, []string{needsNewCode}
		}, func(p *Pipeline) {
			p.Scanner = &scanner.Scanner{Runner: leaks(report), Config: config.Scanners{Gitleaks: true}}
		})
		if len(got.Fixes) != 1 || len(fake.prompts) != asked {
			t.Errorf("after the report %q the agent was asked %d times, want %d; fixes = %+v", report, len(fake.prompts), asked, got.Fixes)
		}
	}
}
