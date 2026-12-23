package bundle

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/fix"
	"github.com/yezz123/mendwire/internal/scanner"
	"github.com/yezz123/mendwire/internal/triage"
)

func answers(proof ...triage.Proof) triage.Result {
	return triage.Result{Answers: []triage.Answer{{Vulnerability: "CVE-1", Verdict: triage.Affected, Reason: "The project uses it everywhere.", Proof: proof}}}
}

func TestReadChecksTheBundle(t *testing.T) {
	t.Parallel()
	const good = "0123456789abcdef.patch"
	fixes := func(items ...Fix) []Repository { return []Repository{{Name: "acme/web", Fixes: items}} }
	checked := func(tools ...string) []Repository {
		return []Repository{{Name: "acme/web", Weaknesses: scanner.Weaknesses{Checked: tools}}}
	}
	tests := []struct {
		name         string
		repositories []Repository
		problem      string
	}{
		{"valid", fixes(Fix{Patch: good}, Fix{}), ""},
		{"path in the patch name", fixes(Fix{Patch: "../" + good}), "invalid patch name"},
		{"missing patch", fixes(Fix{Patch: "ffffffffffffffff.patch"}), "no such file"},
		{"valid answer", []Repository{{Name: "acme/web", Commit: strings.Repeat("a", 40), Triage: answers(triage.Proof{File: "a.py", Line: 1})}}, ""},
		{"answer about a file outside", []Repository{{Name: "acme/web", Triage: answers(triage.Proof{File: "../../x", Line: 1})}}, `about "CVE-1"`},
		{"answer without proof", []Repository{{Name: "acme/web", Triage: answers()}}, `about "CVE-1"`},
		{"bad commit", []Repository{{Name: "acme/web", Commit: "main/../x"}}, "invalid commit"},
		{"bad commit of checks", fixes(Fix{Checks: &Checks{Commit: "main"}}), "invalid commit"},
		{"bad repository", []Repository{{Name: "acme/web/../../x"}}, "invalid repository name"},
		{"workaround for nothing", fixes(Fix{Plan: fix.Plan{Workaround: true}}), "names no vulnerability"},
		{"two repositories", []Repository{{Name: "acme/web"}, {Name: "acme/api"}}, ""},
		{"repository twice", []Repository{{Name: "acme/web"}, {Name: "acme/api"}, {Name: "acme/web"}}, `"acme/web" is in the bundle twice`},
		{"both tools", checked(scanner.Gitleaks, scanner.Zizmor), ""},
		{"tool twice", checked(scanner.Gitleaks, scanner.Zizmor, scanner.Gitleaks), `unexpected tool "gitleaks"`},
		{"tool that does not exist", checked("invented"), `unexpected tool "invented"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, good), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := Write(dir, Bundle{Repositories: tt.repositories}); err != nil {
				t.Fatal(err)
			}
			_, err := Read(dir)
			if tt.problem == "" && err != nil || tt.problem != "" && (err == nil || !strings.Contains(err.Error(), tt.problem)) {
				t.Errorf("err = %v, want %q", err, tt.problem)
			}
		})
	}
}

func TestReadRefusesLinksAndOtherFormats(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.Symlink("/etc/passwd", filepath.Join(dir, "0123456789abcdef.patch")); err != nil {
		t.Skip(err)
	}
	if err := Write(dir, Bundle{Repositories: []Repository{{Name: "a/b", Fixes: []Fix{{Patch: "0123456789abcdef.patch"}}}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(dir); err == nil {
		t.Error("a linked patch was accepted")
	}
	if err := os.WriteFile(filepath.Join(dir, "result.json"), []byte(`{"version":99}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(dir); err == nil {
		t.Error("an unknown format was accepted")
	}
}

func TestProtected(t *testing.T) {
	t.Parallel()
	bad := []string{
		".github/workflows/ci.yml", ".github/CODEOWNERS", "mendwire.yml", ".git/config", ".GIT/config", "../x", "/etc/x", "a/../b",
		".claude/settings.json", "pkg/.claude/settings.json", "docs/CLAUDE.md", ".gitattributes", "sub/.gitattributes",
		".cursor/rules/x.mdc", "GEMINI.md", "skills/triage/SKILL.md", ".agents/skills/x/run.py",
		".github/workflows/a\nb.yml", "a\nb/CLAUDE.md",
		".GitHub/workflows/ci.yml", ".Claude/commands/x.md", "docs/claude.md", ".Husky/pre-commit", "Mendwire.yml",
		"AGENT\u017f.md", "S\u212aILL.md", // macOS opens AGENTS.md and SKILL.md for these
	}
	good := []string{"package.json", "src/github/x.go", "docs/readme.md", ".nvmrc", ".gitignore", "Dockerfile", "examples/mendwire.yml"}
	if got := Protected(slices.Concat(bad, good)); !slices.Equal(got, bad) {
		t.Errorf("got  %q\nwant %q", got, bad)
	}
	for _, pattern := range protected {
		if pattern != foldCase(pattern) {
			t.Errorf("%s never matches; write it as %s", pattern, foldCase(pattern))
		}
	}
}
