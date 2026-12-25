package grade

import (
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/triage"
)

func TestACorrectionDoesNotGiveAwayALabel(t *testing.T) {
	t.Parallel()
	file := File{Questions: []Question{{ID: "web-1", Package: "typing_extensions", Advisory: model.Advisory{ID: "GHSA-1", Aliases: []string{"CVE-2026-1"}}}}}
	good := Correction{Vulnerability: "CVE-2026-1", Package: "typing-extensions", AnotherProject: true, Verdict: triage.Affected, Reason: "Visitors reach it."}
	for name, tt := range map[string]struct {
		change func(*Correction)
		want   string
	}{
		"about another project":       {func(*Correction) {}, ""},
		"about another vulnerability": {func(c *Correction) { c.Vulnerability, c.AnotherProject = "CVE-2026-2", false }, ""},
		"about another package":       {func(c *Correction) { c.Package, c.AnotherProject = "other", false }, ""},
		"about a question":            {func(c *Correction) { c.AnotherProject = false }, `gives away the answer of question "web-1"`},
		"no vulnerability":            {func(c *Correction) { c.Vulnerability = "" }, "are needed"},
		"no reason":                   {func(c *Correction) { c.Reason = " " }, "the reason is empty"},
		"not sure":                    {func(c *Correction) { c.Verdict = triage.NotSure }, "answer must be"},
		"a long text":                 {func(c *Correction) { c.Because = strings.Repeat("é", 501) }, "longer than 500 characters"},
	} {
		c := good
		tt.change(&c)
		if err := file.checkCorrection(c); (err == nil) != (tt.want == "") || err != nil && !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: %v, want %q", name, err, tt.want)
		}
	}
}
