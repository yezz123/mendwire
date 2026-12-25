package bundle

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/triage"
)

func TestTheCodeRepairsOfABundleAreChecked(t *testing.T) {
	t.Parallel()
	good := func() CodeRepair {
		repair := CodeRepair{Rule: "javascript-sql-injection", File: "src/shop.js", Lines: []int{3, 8}, Tests: []string{"tests/shop.test.js"}, Agent: &Agent{CostUSD: 0.5}}
		repair.Patch = repair.PatchFor("acme/web")
		return repair
	}
	for name, tt := range map[string]struct {
		change func(*CodeRepair)
		want   string
	}{
		"a repair":              {func(*CodeRepair) {}, ""},
		"nothing to propose":    {func(r *CodeRepair) { r.Patch, r.Tests, r.Lines, r.Skipped = "", nil, []int{99}, "no test" }, ""},
		"an unknown rule":       {func(r *CodeRepair) { r.Rule = "[skip ci]" }, "no rule has this name"},
		"a rule for reading":    {func(r *CodeRepair) { r.Rule = "reading" }, "no rule has this name"},
		"a file outside":        {func(r *CodeRepair) { r.File = "../shop.js" }, "not the name of a file"},
		"no line":               {func(r *CodeRepair) { r.Lines = nil }, "the lines are wrong"},
		"the same line twice":   {func(r *CodeRepair) { r.Lines = []int{3, 3} }, "the lines are wrong"},
		"a line before all":     {func(r *CodeRepair) { r.Lines = []int{0, 3} }, "the lines are wrong"},
		"a place nobody judged": {func(r *CodeRepair) { r.Lines = []int{3, 9} }, "nobody said"},
		"a harmless place":      {func(r *CodeRepair) { r.Lines = []int{3, 12} }, "nobody said"},
		"the patch of another":  {func(r *CodeRepair) { r.Patch = "0123456789abcdef.patch" }, "unexpected patch"},
		"no test":               {func(r *CodeRepair) { r.Tests = nil }, "no test shows the mistake"},
		"a test that is none":   {func(r *CodeRepair) { r.Tests = []string{"src/shop.js"} }, "cannot be a new test"},
		"a protected test":      {func(r *CodeRepair) { r.Tests = []string{"tests/.npmrc"} }, "cannot be a new test"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir, repair := t.TempDir(), good()
			if err := os.WriteFile(filepath.Join(dir, repair.Patch), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
			tt.change(&repair)
			repository := Repository{Name: "acme/web", CodeRepairs: []CodeRepair{repair}}
			for line, verdict := range map[int]triage.CodeVerdict{3: triage.Real, 8: triage.Real, 12: triage.Harmless} {
				repository.Judged.Judgements = append(repository.Judged.Judgements, triage.Judgement{
					Rule: "opengrep/javascript-sql-injection", File: "src/shop.js", Line: line, Verdict: verdict, Reason: "The id comes from the address.", Proof: []triage.Proof{{File: "a.js", Line: 1, Text: "x"}},
				})
			}
			if err := Write(dir, Bundle{Repositories: []Repository{repository}}); err != nil {
				t.Fatal(err)
			}
			got, err := Read(dir)
			if tt.want == "" && (err != nil || got.CostUSD() != 0.5) || tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)) {
				t.Errorf("cost %v, error %v", got.CostUSD(), err)
			}
		})
	}
	t.Run("twice", func(t *testing.T) {
		t.Parallel()
		dir, repair := t.TempDir(), good()
		repair.Patch = ""
		if err := Write(dir, Bundle{Repositories: []Repository{{Name: "acme/web", CodeRepairs: []CodeRepair{repair, repair}}}}); err != nil {
			t.Fatal(err)
		}
		if _, err := Read(dir); err == nil || !strings.Contains(err.Error(), "two repairs") {
			t.Errorf("error %v", err)
		}
	})
}
