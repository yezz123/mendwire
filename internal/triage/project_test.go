package triage

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// checkout writes a small project that uses starlette, but not its StaticFiles.
func checkout(t *testing.T) string {
	t.Helper()
	outside := t.TempDir()
	dir := filepath.Join(outside, "project")
	files := map[string]string{
		"app/policy.py":               "import starlette\n\ndef path(request):\n    return   request.url.path\n",
		"app/other.py":                "x = 1\n# an HTTP\n# endpoint for \"static files\"\nreturn request.url.path\n",
		"app/names.py":                "class ImageField: pass\n",
		"app/settings.py":             "OPTIONS = {\"allowHtml\":True}\n",
		"docs/guide.md":               "Never use StaticFiles.\n",
		"README":                      "It has no StaticFiles.\n",
		"node_modules/x/index.js":     "StaticFiles\n",
		"target/debug/build.py":       "StaticFiles\n",
		"target/CACHEDIR.TAG":         "",
		"services/vendor/orders.py":   "class Orders:\n    pass\n",
		"uv.lock":                     "name = \"starlette\"\nStaticFiles\n",
		"logo.bin":                    "\x00StaticFiles",
		"pyproject.toml":              "dependencies = [\"starlette\"]\n",
		"../secret.txt":               "hidden value\n",
		"requirements/production.txt": "starlette==0.49.3\n",
		"deps.txt":                    "starlette==0.49.3\n",
	}
	for name, text := range files {
		full := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("../secret.txt", filepath.Join(dir, "link.txt")); err != nil {
		t.Fatal(err)
	}
	return dir
}

const (
	advisory = "Paths in StaticFiles and HTTPEndpoint are not checked. An image field is safe, and so is a text area."
	reason   = "The project does something with the path."
)

func TestProofsAreLookedUp(t *testing.T) {
	t.Parallel()
	project, err := Open(checkout(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = project.Close() }) // after the parallel cases
	line := func(file string, number int, text string) Proof { return Proof{File: file, Line: number, Text: text} }
	search := func(text string) Proof { return Proof{Search: text} }
	tests := []struct {
		name    string
		verdict Verdict
		proof   []Proof
		problem string // "" means that the answer stands
	}{
		{"a line", Affected, []Proof{line("app/policy.py", 4, "return request.url.path")}, ""},
		{"a wrong line number", Affected, []Proof{line("app/policy.py", 1, "request.url.path")}, ""},
		{"a made-up line", Affected, []Proof{line("app/policy.py", 4, "request.headers")}, "does not contain"},
		{"a made-up file", Affected, []Proof{line("app/none.py", 4, "request.url.path")}, "cannot be read"},
		{"no quote", Affected, []Proof{line("app/policy.py", 4, " ")}, "does not quote"},
		{"a file outside", Affected, []Proof{line("../secret.txt", 1, "hidden value")}, "not inside the project"},
		{"an absolute path", Affected, []Proof{line("/etc/hosts", 1, "localhost")}, "not inside the project"},
		{"a link to the outside", Affected, []Proof{line("link.txt", 1, "hidden value")}, "cannot be read"},
		{"a folder", Affected, []Proof{line("app", 1, "policy")}, "cannot be read"},
		{"only the lock file", Affected, []Proof{line("uv.lock", 1, `name = "starlette"`)}, "do not show how"},
		{"only the manifest", Affected, []Proof{line("pyproject.toml", 1, "starlette")}, "do not show how"},
		{"only a list for pip", Affected, []Proof{line("requirements/production.txt", 1, "starlette==0.49.3")}, "do not show how"},
		{"only the declaring file", Affected, []Proof{line("deps.txt", 1, "starlette==0.49.3")}, "do not show how"},
		{"only the documentation", Affected, []Proof{line("docs/guide.md", 1, "Never use StaticFiles.")}, "do not show how"},
		{"only the documentation, against it", NotAffected, []Proof{line("docs/guide.md", 1, "Never use StaticFiles.")}, "do not show how"},
		{"only the documentation without a type", NotAffected, []Proof{line("README", 1, "It has no StaticFiles.")}, "do not show how"},
		{"only another project's code", NotAffected, []Proof{line("node_modules/x/index.js", 1, "StaticFiles")}, "do not show how"},
		{"only a built file", NotAffected, []Proof{line("target/debug/build.py", 1, "StaticFiles")}, "do not show how"},
		{"own code in a folder called vendor", Affected, []Proof{line("services/vendor/orders.py", 1, "class Orders:")}, ""},
		{"the documentation and a line", NotAffected, []Proof{line("docs/guide.md", 1, "Never use StaticFiles."), line("app/other.py", 1, "x = 1")}, ""},
		{"a search for an affected project", Affected, []Proof{search("StaticFiles")}, "cannot prove"},
		{"a search", NotAffected, []Proof{search("staticfiles")}, ""},
		{"a search that finds something", NotAffected, []Proof{search("Request.URL")}, "does find something, in app/"},
		{"a search in a folder called vendor", NotAffected, []Proof{search("class Orders")}, "does find something, in services/vendor/orders.py"},
		{"a search with other spaces", NotAffected, []Proof{search("def path( request )")}, "does find something, in app/policy.py"},
		{"a search for two lines", NotAffected, []Proof{search("def path(request): return request.url.path")}, "does find something, in app/policy.py"},
		{"a search without the quotation marks", NotAffected, []Proof{search("allowHtml: true")}, "does find something, in app/settings.py"},
		{"a search with an invisible letter", NotAffected, []Proof{search("request\u200b.url")}, "does find something, in app/"},
		{"a search for a name that a comment has as two words", NotAffected, []Proof{search("StaticFiles")}, ""},
		{"a search for the words of a comment", NotAffected, []Proof{search("Static Files")}, "does find something, in app/other.py"},
		{"a search for two words that the advisory has as one", NotAffected, []Proof{search("HTTP Endpoint")}, ""},
		{"a search for two words that the code has as one", NotAffected, []Proof{search("image field")}, "does find something, in app/names.py"},
		{"a search for a name that the advisory has as two words", NotAffected, []Proof{search("TextArea")}, "none of the texts"},
		{"a search for nothing in particular", NotAffected, []Proof{search("xyzzy")}, "none of the texts"},
		{"a search that is too short", NotAffected, []Proof{search("zz")}, "too short"},
		{"a search that is too short without its spaces", NotAffected, []Proof{search("( )  ;")}, "too short"},
		{"one good and one wrong search", NotAffected, []Proof{search("StaticFiles"), search("starlette")}, "does find something"},
		{"a line that rules it out", NotAffected, []Proof{line("app/other.py", 1, "x = 1")}, ""},
		{"nothing", NotAffected, nil, "needs a proof"},
		{"both kinds in one", NotAffected, []Proof{{File: "app/other.py", Text: "x = 1", Search: "StaticFiles"}}, "either a line"},
		{"unsure without proof", NotSure, nil, ""},
		{"unsure with a line", NotSure, []Proof{line("app/other.py", 1, "x = 1")}, ""},
		{"unsure with a search", NotSure, []Proof{search("StaticFiles")}, ""},
		{"unsure with a wrong line", NotSure, []Proof{line("app/none.py", 1, "nothing")}, ""},
		{"unsure with a wrong search", NotSure, []Proof{search("starlette")}, ""},
		{"unsure with a wrong path", NotSure, []Proof{line("../secret.txt", 1, "hidden value")}, ""},
		{"unsure with a wrong form", NotSure, make([]Proof, maxProof+1), ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			answer := Answer{Verdict: tt.verdict, Reason: reason, Proof: tt.proof}
			got, err := project.verify(answer, advisory, []string{"deps.txt"})
			if (err == nil) != (tt.problem == "") || err != nil && !strings.Contains(err.Error(), tt.problem) {
				t.Fatalf("error = %v, want %q", err, tt.problem)
			}
			if tt.name == "a wrong line number" && got.Proof[0].Line != 4 {
				t.Errorf("the line was not corrected: %+v", got.Proof)
			}
			kept := len(tt.proof)
			if strings.HasPrefix(tt.name, "unsure with a wrong") {
				kept = 0
			}
			if err == nil && len(got.Proof) != kept {
				t.Errorf("proofs = %+v, want %d of them", got.Proof, kept)
			}
		})
	}
}

func TestASpaceStaysOnlyBetweenTwoWords(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]string{
		"  def Path( request ) :\r\n\treturn  'None'\n": "def path(request):return none",
		"x = 1":               "x=1",
		"in 2\tof _names":     "in 2 of _names",
		"caf\u00e9\u00a0Noir": "caf\u00e9 noir",
		"a \u200b b \"c\"":    "a b c",
		" \n":                 "",
	} {
		if got := string(squeeze([]byte(text))); got != want {
			t.Errorf("%q became %q, want %q", text, got, want)
		}
	}
}

func TestFilesThatDeclarePackages(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]bool{
		"uv.lock": true, "go.sum": true, "go.work.sum": true, "web/package.json": true, "web/pnpm-workspace.yaml": true, "PyProject.toml": true,
		"Pipfile": true, "setup.cfg": true, "go.work": true, "requirements.txt": true, "dev-requirements.txt": true, "requirements.in": true,
		"constraints.txt": true, "constraints-dev.txt": true, "api/requirements/dev.txt": true, "requirements/ci/linux.txt": true,
		"app.py": false, "docs/notes.txt": false, "CMakeLists.txt": false, "requirements/check.py": false, "requirements.py": false,
	} {
		if got := Declares(name); got != want {
			t.Errorf("Declares(%q) = %t", name, got)
		}
	}
}

func TestNearestLineCounts(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.py"), []byte("call()\n\n\n\ncall()\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	project, err := Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = project.Close() })
	for asked, want := range map[int]int{0: 1, 2: 1, 4: 5, 99: 5} {
		if got, err := project.line(Proof{File: "a.py", Line: asked, Text: "call()"}); err != nil || got.Line != want {
			t.Errorf("line %d became %d (%v), want %d", asked, got.Line, err, want)
		}
	}
}

func TestAnswersNeedTheRightForm(t *testing.T) {
	t.Parallel()
	proof := []Proof{{File: "a.py", Line: 1, Text: "abc"}}
	for name, answer := range map[string]Answer{
		"unknown verdict": {Verdict: "safe", Reason: reason, Proof: proof},
		"unknown reach":   {Verdict: Affected, Reach: "maybe", Reason: reason, Proof: proof},
		"no reason":       {Verdict: Affected, Reason: "yes", Proof: proof},
		"a long reason":   {Verdict: Affected, Reason: strings.Repeat("a", maxReason+1), Proof: proof},
		"a key":           {Verdict: Affected, Reason: "The file holds ghp_" + strings.Repeat("a", 36) + ".", Proof: proof},
		"many proofs":     {Verdict: Affected, Reason: reason, Proof: make([]Proof, maxProof+1)},
	} {
		if answer.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestDeclares(t *testing.T) {
	t.Parallel()
	for file, want := range map[string]bool{
		"package.json": true, "web/yarn.lock": true, "go.sum": true, "api/pyproject.toml": true,
		"requirements-dev.txt": true, "requirements/base.txt": true, "dev-requirements.txt": true, "constraints.txt": true,
		"src/requirements.py": false, "notes.txt": false, "main.go": false,
	} {
		if got := Declares(file); got != want {
			t.Errorf("Declares(%q) = %v, want %v", file, got, want)
		}
	}
}
