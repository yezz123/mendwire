package bundle

import (
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/leak"
)

func TestTheSecretsOfABundleAreChecked(t *testing.T) {
	t.Parallel()
	sum, commit := strings.Repeat("a", 64), strings.Repeat("b", 40)
	places := []leak.Place{{Line: 3, Column: 7}}
	change := SecretChange{"src/pay.js", places, sum}
	for name, tt := range map[string]struct {
		secrets Secrets
		problem string
	}{
		"a change":           {Secrets{Changes: []SecretChange{change}}, ""},
		"a reason":           {Secrets{Left: []leak.Left{{File: "a.js", Line: 1, Commit: commit, Reason: "x"}}}, ""},
		"twice":              {Secrets{Changes: []SecretChange{change, change}}, "changes twice"},
		"outside":            {Secrets{Changes: []SecretChange{{"../pay.js", places, sum}}}, "may not change"},
		"a workflow":         {Secrets{Changes: []SecretChange{{".github/workflows/ci.yml", places, sum}}}, "may not change"},
		"a name over lines":  {Secrets{Changes: []SecretChange{{"a\nb.js", places, sum}}}, "may not change"},
		"no sum":             {Secrets{Changes: []SecretChange{{"a.js", places, "x"}}}, "the sum"},
		"no place":           {Secrets{Changes: []SecretChange{{"a.js", nil, sum}}}, "0 secrets"},
		"a line before all":  {Secrets{Changes: []SecretChange{{"a.js", []leak.Place{{Line: 0, Column: 1}}, sum}}}, "no line 0"},
		"a place twice":      {Secrets{Changes: []SecretChange{{"a.js", []leak.Place{{Line: 3, Column: 7}, {Line: 3, Column: 7}}, sum}}}, "changes twice in line 3"},
		"too many":           {Secrets{Changes: make([]SecretChange, maxWorkflows+1)}, "too many"},
		"a reason elsewhere": {Secrets{Left: []leak.Left{{File: "/etc/x", Line: 1, Commit: commit}}}, "is wrong"},
		"a long reason":      {Secrets{Left: []leak.Left{{File: "a.js", Line: 1, Commit: commit, Reason: strings.Repeat("x", leak.MaxReason+1)}}}, "is wrong"},
	} {
		dir := t.TempDir()
		if err := Write(dir, Bundle{Repositories: []Repository{{Name: "acme/web", Secrets: tt.secrets}}}); err != nil {
			t.Fatal(err)
		}
		_, err := Read(dir)
		if (err == nil) != (tt.problem == "") || err != nil && !strings.Contains(err.Error(), tt.problem) {
			t.Errorf("%s: error = %v, want %q", name, err, tt.problem)
		}
	}
}
