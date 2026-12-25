package pipeline

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/fix"
	"github.com/yezz123/mendwire/internal/gittest"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/scan"
	"github.com/yezz123/mendwire/internal/source"
	"github.com/yezz123/mendwire/internal/spend"
	"github.com/yezz123/mendwire/internal/triage"
)

// Updates and their tests need no model, so they go on without money. The agent
// had no attempt then, and a later run asks it.
func TestUpdatesGoOnWithoutMoneyForTheAgent(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		allowance spend.Allowance
		starts    int
	}{
		"used up": {spend.Allowance{Spent: 50}, 0},
		"enough":  {spend.Allowance{USD: 5, Usual: 5}, 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fake := &tools{claude: func(dir string) (string, error) {
				gittest.Write(t, dir, "code.txt", "uses ui 2\n")
				return `{"subtype":"success","result":"Moved to the new API.","total_cost_usd":0.25}`, nil
			}}
			purse, memory := spend.NewPurse(test.allowance), LoadMemory("")
			got, _ := runWith(t, fake, func(cfg *config.Config) { cfg.Repositories[0].Test = []string{needsNewCode} }, func(p *Pipeline) {
				p.Agent.Purse, p.Memory = purse, memory
			})
			made := got.Fixes[0]
			if len(fake.prompts) != test.starts || got.Error != "" || made.Outcome.Status != fix.StatusFixed || made.Patch == "" {
				t.Fatalf("the agent started %d times: %+v", len(fake.prompts), made)
			}
			if test.starts == 0 && (made.Tests.After != bundle.TestsFailed || made.Agent != nil || len(memory.state.Failed) != 0) {
				t.Errorf("fix = %+v, memory = %+v", made, memory.state)
			}
			if told := strings.Contains(strings.Join(purse.Notes(50), " "), "1 job for the agent did not start, because"); told != (test.starts == 0) {
				t.Errorf("notes = %q", purse.Notes(50))
			}
		})
	}
}

// rated gives every vulnerability of a source the same rating.
type rated struct {
	source.Source
	severity model.Severity
}

func (r rated) Find(ctx context.Context, components []model.Component) (source.Result, error) {
	result, err := r.Source.Find(ctx, components)
	for i := range result.Matches {
		result.Matches[i].Advisory.Severity = r.severity
	}
	return result, err
}

func TestWorkaroundsNeedMoneyToo(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		severity model.Severity
		want     fix.Status
	}{
		"one that can wait": {model.SeverityHigh, ""},
		"an urgent one":     {model.SeverityCritical, fix.StatusWorkaround},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fake := claudeWrites(t, "code.txt", goodWorkaround)
			got, _ := runWith(t, fake, func(cfg *config.Config) {
				cfg.Triage.Mode = config.TriageLead
			}, func(p *Pipeline) {
				p.Engine = &scan.Engine{Sources: []source.Source{rated{unfixed{"CVE-1"}, test.severity}}}
				p.Triager = &triage.Triager{Asker: &reader{}, Budget: triage.NewBudget(5), Now: time.Now}
				p.Memory = LoadMemory("")
				p.Agent.Purse = spend.NewPurse(spend.Allowance{USD: 2, Spent: 45}) // all of it for urgent ones
			})
			if len(got.Fixes) != 1 || got.Fixes[0].Outcome.Status != test.want {
				t.Fatalf("fixes = %+v", got.Fixes)
			}
			if skipped := got.Fixes[0].Skipped; (skipped == "") != (test.want != "") || skipped != "" && !strings.Contains(skipped, "too little is left of this month's money for AI") {
				t.Errorf("skipped = %q", skipped)
			}
		})
	}
}
