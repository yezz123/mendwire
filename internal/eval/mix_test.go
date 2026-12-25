package eval

import (
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/grade"
	"github.com/yezz123/mendwire/internal/triage"
)

// The report sets the mix that triage uses against each of its models alone.
func TestAMixIsComparedWithASingleModel(t *testing.T) {
	t.Parallel()
	c := newCentral(t, "single")
	strong := newProvider(t)
	strong.cost = 0.1
	c.cfg.Providers = append(c.cfg.Providers, config.Provider{Name: "other", URL: strong.url})
	c.cfg.Triage.Backup, c.cfg.Triage.BackupWhenNotSure = []string{"other/m"}, true
	c.cfg.Eval.Models = []string{"test/m", "other/m", config.Mix}
	const affected = `"answer":"affected","reach":"easy","proof":[{"file":"app.py","line":4,"text":"alpha_lib.render(text)"}]`
	const unsure = `"answer":"not sure","reach":"unknown","proof":[]`
	c.script(func(id, _ string) string {
		if id == "ADV-shop-1" {
			return affected
		}
		return unsure
	})
	strong.script = func(string, string) string { return affected }
	second := question("shop-2", "beta-lib", triage.Affected)
	c.repository("acme/shop", shop, "", question("shop-1", "alpha-lib", triage.Affected), second)

	results := c.run(Weekly)
	want := map[string]struct {
		same int
		cost string
	}{
		"test/m":   {1, "$0.04"},
		"other/m":  {2, "$0.40"},
		config.Mix: {2, "$0.24"}, // only one question went on
	}
	if len(results.Arms) != len(want) {
		t.Fatalf("arms = %+v", results.Arms)
	}
	report := grade.Markdown(results)
	for _, arm := range results.Arms {
		if arm.Same != want[arm.Model].same || !strings.Contains(report, want[arm.Model].cost) {
			t.Errorf("%s: %d of %d are right, want %d for %s in\n%s", arm.Model, arm.Same, arm.Total, want[arm.Model].same, want[arm.Model].cost, report)
		}
	}
	for _, text := range []string{
		"The mix: test/m answers, other/m takes over as number 2 when a provider fails or an answer stays open.",
		"- single, test/m against mix: only test/m right on 0, only mix right on 1, no clear difference",
		"- single, other/m against mix: only other/m right on 0, only mix right on 0, no clear difference",
	} {
		if !strings.Contains(report, text) {
			t.Errorf("missing %q in\n%s", text, report)
		}
	}
	if strings.Contains(report, "test/m against other/m") {
		t.Error("two models alone are compared too")
	}
}

func TestAMixNeedsAllItsModels(t *testing.T) {
	t.Parallel()
	c := newCentral(t, "single")
	c.cfg.Providers = append(c.cfg.Providers, config.Provider{Name: "other", URL: "http://127.0.0.1:1", Key: "OTHER_KEY"})
	c.cfg.Triage.Backup = []string{"other/m"}
	c.repository("acme/shop", shop, "", question("shop-1", "alpha-lib", triage.Affected))
	if err := c.runner(Weekly).Ready(); err == nil || !strings.Contains(err.Error(), "mix cannot run the arm single") || !strings.Contains(err.Error(), "OTHER_KEY") {
		t.Errorf("err = %v", err)
	}
	c.cfg.Eval.Models = []string{"test/m"}
	if err := c.runner(Weekly).Ready(); err != nil {
		t.Errorf("one model alone needs no other: %v", err)
	}
}
