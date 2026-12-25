package eval

import (
	"reflect"
	"testing"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/grade"
	"github.com/yezz123/mendwire/internal/triage"
)

func TestOnlyOneArmHearsWhatPeopleCorrected(t *testing.T) {
	t.Parallel()
	want := []triage.Corrected{
		{Vulnerability: "CVE-2026-9", ThisProject: true, Answer: "affected", Reason: "The upload page calls it.", AgentSaid: "not affected", AgentReason: "Nobody calls it."},
		{Vulnerability: "CVE-2026-1", Answer: "affected", Reason: "It runs in a plugin."},
	}
	for _, arm := range config.EvalArms {
		if arm == "always-not-sure" || arm == "single-false-region" { // no model, and no region here
			continue
		}
		c := newCentral(t, arm)
		alpha, beta := question("shop-1", "alpha-lib", triage.NotSure), question("shop-2", "beta-lib", triage.NotSure)
		alpha.Advisory.ID = "CVE-2026-1"
		c.repository("acme/shop", shop, "Frozen notes.", alpha, beta)
		c.corrects(
			grade.Correction{Vulnerability: "CVE-2026-9", Package: "alpha_lib", Verdict: triage.Affected, Reason: want[0].Reason, Said: triage.NotAffected, Because: want[0].AgentReason},
			grade.Correction{Vulnerability: "CVE-2026-1", Package: "alpha-lib", AnotherProject: true, Verdict: triage.Affected, Reason: want[1].Reason},
			grade.Correction{Vulnerability: "CVE-2026-9", Package: "gamma-lib", Verdict: triage.Affected, Reason: "This is about none of the questions."},
		)
		c.run(Weekly)
		heard := 0
		for _, task := range c.model.tasks() {
			switch {
			case len(task.Corrections) == 0:
			case arm != "single-corrections" || task.Package != "alpha-lib" || !reflect.DeepEqual(task.Corrections, want):
				t.Errorf("%s hears about %s: %+v", arm, task.Package, task.Corrections)
			default:
				heard++
			}
		}
		if (heard > 0) != (arm == "single-corrections") {
			t.Errorf("%s heard %d times what people corrected", arm, heard)
		}
	}
}

func TestWithoutCorrectionsTheArmIsTheSameAsSingle(t *testing.T) {
	t.Parallel()
	c := newCentral(t, "single", "single-corrections")
	c.repository("acme/shop", shop, "Frozen notes.", question("shop-1", "alpha-lib", triage.NotSure))
	results := c.run(Weekly)
	if slot := slotOf(t, results, "acme/shop", "single-corrections", 1); slot.Status != grade.NotRun || slot.Reason != grade.ReasonSameAsSingle || len(c.hosts.all()) != 1 {
		t.Errorf("%+v with %d hosts, want only the one of single", slot, len(c.hosts.all()))
	}
	if arm := results.Arms[len(results.Arms)-1]; arm.Arm != "single-corrections" || arm.Same != 1 || arm.Total != 1 {
		t.Errorf("the summary is %+v, want 1 of 1", arm)
	}
}
