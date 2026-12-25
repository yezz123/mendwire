package scanner

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/model"
)

func TestLooking(t *testing.T) {
	t.Parallel()
	got, err := Looking([]string{"workflows", "secrets"})
	if want := (config.Scanners{Gitleaks: true, Zizmor: true}); err != nil || got != want {
		t.Errorf("got %+v, %v", got, err)
	}
	if _, err := Looking([]string{"secrets", "secret"}); err == nil || !strings.Contains(err.Error(), `"secret": use one or more of secrets, workflows, infrastructure`) {
		t.Errorf("error = %v", err)
	}
	for _, kind := range Kinds {
		if !slices.Contains(OwnFiles, kind.Check) {
			t.Errorf("%s belongs to no check of a project's own files", kind.Name)
		}
	}
}

func TestWithout(t *testing.T) {
	t.Parallel()
	const pem = "-----BEGIN KEY-----\n%s\n-----END KEY-----\n"
	secret := func(file string, line, end int) model.Weakness {
		return model.Weakness{Tool: Gitleaks, Rule: "key", File: file, Line: line, End: end}
	}
	unsafe := func(file string, line int) model.Weakness {
		return model.Weakness{Tool: Zizmor, Rule: "unpinned-uses", File: file, Line: line}
	}
	type version struct {
		files map[string]string
		found []model.Weakness
	}
	one := version{map[string]string{"a.py": "x\nkey = 'one'\n"}, []model.Weakness{secret("a.py", 2, 2)}}
	block := version{map[string]string{"k.pem": fmt.Sprintf(pem, "one")}, []model.Weakness{secret("k.pem", 1, 3)}}
	workflow := version{map[string]string{"ci.yml": "uses: a@v1\n"}, []model.Weakness{unsafe("ci.yml", 1)}}
	for name, tt := range map[string]struct {
		before, now version
		known       int
	}{
		"the same":                 {one, one, 1},
		"an empty older version":   {version{}, one, 0},
		"its line moved":           {one, version{map[string]string{"a.py": "\n\n  key = 'one'"}, []model.Weakness{secret("a.py", 3, 3)}}, 1},
		"it moved to another file": {one, version{map[string]string{"b.py": "key = 'one'\n"}, []model.Weakness{secret("b.py", 1, 1)}}, 1},
		"another secret instead":   {one, version{map[string]string{"a.py": "x\nkey = 'two'\n"}, []model.Weakness{secret("a.py", 2, 2)}}, 0},
		"another key in a block":   {block, version{map[string]string{"k.pem": fmt.Sprintf(pem, "two")}, []model.Weakness{secret("k.pem", 1, 3)}}, 0},

		"a copy": {one, version{map[string]string{"0.py": "key = 'one'\n", "a.py": "x\nkey = 'one'\n"}, []model.Weakness{
			secret("0.py", 1, 1), secret("a.py", 2, 2),
		}}, 1},
		"two on one line": {
			version{map[string]string{"a.py": "one, two\n"}, []model.Weakness{secret("a.py", 1, 1), secret("a.py", 1, 1)}},
			version{map[string]string{"a.py": "one, two\n"}, []model.Weakness{secret("a.py", 1, 1), secret("a.py", 1, 1), secret("a.py", 1, 1)}},
			2,
		},
		"a line that is not there": {
			version{one.files, []model.Weakness{secret("a.py", 9, 9), secret("a.py", -3, -2), secret("a.py", 0, 0)}},
			version{one.files, []model.Weakness{secret("a.py", 9, 9), secret("a.py", -3, -2), secret("a.py", 0, 0)}},
			0,
		},
		"a secret nobody can read": {version{nil, one.found}, version{nil, one.found}, 0},
		"a link out of the project": {
			version{map[string]string{"a.py": "-> outside"}, []model.Weakness{secret("a.py", 1, 1)}},
			version{map[string]string{"a.py": "-> outside"}, []model.Weakness{secret("a.py", 1, 1)}},
			0,
		},
		"an updated action":           {workflow, version{map[string]string{"ci.yml": "uses: a@v2\n"}, []model.Weakness{unsafe("ci.yml", 1)}}, 1},
		"one more in the workflow":    {workflow, version{map[string]string{"ci.yml": "uses: b@v1\nuses: a@v1\n"}, []model.Weakness{unsafe("ci.yml", 1), unsafe("ci.yml", 2)}}, 1},
		"the same in another file":    {workflow, version{map[string]string{"cd.yml": "uses: a@v1\n"}, []model.Weakness{unsafe("cd.yml", 1)}}, 0},
		"another rule, the same line": {workflow, version{workflow.files, []model.Weakness{{Tool: Zizmor, Rule: "artipacked", File: "ci.yml", Line: 1}}}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			outside := filepath.Join(t.TempDir(), "outside")
			folder := func(files map[string]string) string {
				dir := t.TempDir()
				for file, text := range files {
					path := filepath.Join(dir, file)
					err := os.WriteFile(outside, []byte("key = 'one'\n"), 0o600)
					if text == "-> outside" {
						err = os.Symlink(outside, path)
					} else if err == nil {
						err = os.WriteFile(path, []byte(text), 0o600)
					}
					if err != nil {
						t.Fatal(err)
					}
				}
				return dir
			}
			got := Weaknesses{Found: slices.Clone(tt.now.found)}
			known := got.Without(folder(tt.now.files), Weaknesses{Found: tt.before.found}, folder(tt.before.files))
			if known != tt.known || len(got.Found) != len(tt.now.found)-known {
				t.Errorf("%d known, want %d, and left is %+v", known, tt.known, got.Found)
			}
			if len(got.Found) > 0 && got.Found[0] != tt.now.found[0] { // the new one is the first in each case
				t.Errorf("left is %+v, want %+v", got.Found, tt.now.found[0])
			}
		})
	}
}

// Thousands of problems can be on one long line, and the text can be a secret.
func TestPlaceKeepsNoText(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.py"), []byte(strings.Repeat("key = 'one' ", 100)), 0o600); err != nil {
		t.Fatal(err)
	}
	if all := place(dir, []model.Weakness{{File: "a.py", Line: 1}}); len(all[0].text) != sha256.Size {
		t.Errorf("it keeps %q", all[0].text)
	}
}
