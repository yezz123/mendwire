package bundle

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/fix"
	"github.com/yezz123/mendwire/internal/glob"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/plan"
	"github.com/yezz123/mendwire/internal/scanner"
	"github.com/yezz123/mendwire/internal/steer"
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
	older := func(commit string) []Repository {
		return []Repository{{Name: "acme/web", Weaknesses: scanner.Weaknesses{Found: []model.Weakness{{Tool: scanner.Gitleaks, Commit: commit}}}}}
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
		{"answer to a review", fixes(Fix{Review: &Review{Commit: strings.Repeat("a", 40), Asks: []string{"review-1"}, Patch: good}}), ""},
		{"answer to nobody", fixes(Fix{Review: &Review{Commit: strings.Repeat("a", 40)}}), "an answer to 0 wishes"},
		{"answer about a bad commit", fixes(Fix{Review: &Review{Commit: "main", Asks: []string{"review-1"}}}), "invalid commit"},
		{"answer with a patch outside", fixes(Fix{Review: &Review{Commit: strings.Repeat("a", 40), Asks: []string{"review-1"}, Patch: "../x.patch"}}), "patch"},
		{"endless answer", fixes(Fix{Review: &Review{Commit: strings.Repeat("a", 40), Asks: []string{"review-1"}, Answer: strings.Repeat("a", MaxAnswer+1)}}), "too long"},
		{"bad repository", []Repository{{Name: "acme/web/../../x"}}, "invalid repository name"},
		{"workaround for nothing", fixes(Fix{Plan: fix.Plan{Workaround: true}}), "names no vulnerability"},
		{"two repositories", []Repository{{Name: "acme/web"}, {Name: "acme/api"}}, ""},
		{"repository twice", []Repository{{Name: "acme/web"}, {Name: "acme/api"}, {Name: "acme/web"}}, `"acme/web" is in the bundle twice`},
		{"the same for GitHub", []Repository{{Name: "acme/web"}, {Name: "Acme/Web"}}, `"Acme/Web" is in the bundle twice`},
		{"all tools", checked(slices.DeleteFunc(slices.Clone(scanner.OwnFiles), func(tool string) bool { return tool == scanner.Access })...), ""},
		{"tool twice", checked(scanner.Gitleaks, scanner.Zizmor, scanner.Gitleaks), `unexpected tool "gitleaks"`},
		{"tool that does not exist", checked("invented"), `unexpected tool "invented"`},
		{"secret in an older commit", older(strings.Repeat("a", 40)), ""},
		{"bad commit of a secret", older("main/../../../x"), "invalid commit"},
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

func TestThePlanOfARun(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	step := plan.Step{Repository: "acme/web", Kind: plan.Updates, By: plan.ByLead, State: plan.Finished, CostUSD: 0.5}
	want := Bundle{
		Repositories: []Repository{{Name: "acme/web", Triage: triage.Result{CostUSD: 0.25}, Fixes: []Fix{{Agent: &Agent{CostUSD: 0.5}}, {}}}},
		Plan:         &plan.Record{CostUSD: 0.125, Steps: []plan.Step{step}},
	}
	if err := Write(dir, want); err != nil {
		t.Fatal(err)
	}
	got, err := Read(dir)
	if err != nil || got.CostUSD() != 0.875 || !slices.Equal(got.Plan.Steps, want.Plan.Steps) {
		t.Errorf("plan = %+v for $%v, %v", got.Plan, got.CostUSD(), err)
	}

	want.Plan.Steps[0].Repository = "acme/web](https://evil.test)"
	if err := Write(dir, want); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(dir); err == nil || !strings.Contains(err.Error(), "unknown job") {
		t.Errorf("a plan about no repository is read, %v", err)
	}
}

func TestJobsThatDidNotRun(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	held := steer.Held{Kind: steer.Repair, Repository: "acme/web", Subject: "ui", MostUSD: 4, Why: steer.NeedsYes}
	if err := Write(dir, Bundle{Held: []steer.Held{held}}); err != nil {
		t.Fatal(err)
	}
	if got, err := Read(dir); err != nil || !slices.Equal(got.Held, []steer.Held{held}) {
		t.Errorf("held = %+v, %v", got.Held, err)
	}
	held.Why = "because | of <this>"
	if err := Write(dir, Bundle{Held: []steer.Held{held}}); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(dir); err == nil || !strings.Contains(err.Error(), "unknown state") {
		t.Errorf("a reason that nobody knows: %v", err)
	}
}

func TestPrepareForgetsAnEarlierRun(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "results")
	for range 2 { // the first time, there is no folder
		if err := Prepare(dir); err != nil {
			t.Fatal(err)
		}
		if _, err := Read(dir); err == nil {
			t.Error("the results of the earlier run are still there")
		}
		if err := Write(dir, Bundle{}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestReason(t *testing.T) {
	t.Parallel()
	for want, item := range map[string]Fix{
		"a pull request is open":                         {Skipped: "a pull request is open"},
		"still vulnerable: 1.0.0":                        {Outcome: fix.Outcome{Detail: "still vulnerable: 1.0.0\nand the output of a tool"}},
		"the update did not resolve the vulnerabilities": {},
	} {
		if got := item.Reason(); got != want {
			t.Errorf("Reason() = %q, want %q", got, want)
		}
	}
}

func TestPatchNames(t *testing.T) {
	t.Parallel()
	finding := func(id string) []model.Finding { return []model.Finding{{Advisory: model.Advisory{ID: id}}} }
	seen := map[string]bool{}
	for _, name := range []string{
		PatchName("acme/web", fix.Plan{Ecosystem: "npm", Name: "ui"}),
		PatchName("acme/api", fix.Plan{Ecosystem: "npm", Name: "ui"}),
		PatchName("acme/web", fix.Plan{Ecosystem: "PyPI", Name: "ui"}),
		PatchName("acme/web", fix.Plan{Ecosystem: "npm", Name: "../ui"}),
		PatchName("acme/web", fix.Plan{Ecosystem: "npm", Name: "ui", Workaround: true, Findings: finding("CVE-1")}),
		PatchName("acme/web", fix.Plan{Ecosystem: "npm", Name: "ui", Workaround: true, Findings: finding("CVE-2")}),
	} {
		if _, err := PatchPath("results", name); err != nil || seen[name] {
			t.Errorf("%s is not a name of its own: %v", name, err)
		}
		seen[name] = true
	}
}

func TestReadChecksTheFiles(t *testing.T) {
	t.Parallel()
	const patch = "0123456789abcdef.patch"
	link := func(path string) error {
		return errors.Join(os.Rename(path, path+".real"), os.Symlink(path+".real", path))
	}
	above := func(limit int64) func(string) error {
		return func(path string) error { return os.Truncate(path, limit+1) }
	}
	tests := []struct {
		name, file string
		change     func(path string) error
		problem    string
	}{
		{"patch that is a link", patch, link, patch + " is not a regular file"},
		{"large patch", patch, above(maxPatchSize), patch + " is larger than 32 MB"},
		{"result that is a link", resultFile, link, "result.json is not a regular file"},
		{"large result", resultFile, above(maxResultSize), "result.json is larger than 256 MB"},
		{"missing result", resultFile, os.Remove, "no such file"},
		{"other format", resultFile, func(path string) error { return os.WriteFile(path, []byte(`{"version":99}`), 0o600) }, "format 99"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, patch), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := Write(dir, Bundle{Repositories: []Repository{{Name: "acme/web", Fixes: []Fix{{Patch: patch}}}}}); err != nil {
				t.Fatal(err)
			}
			if err := tt.change(filepath.Join(dir, tt.file)); err != nil {
				t.Fatal(err)
			}
			if _, err := Read(dir); err == nil || !strings.Contains(err.Error(), tt.problem) {
				t.Errorf("err = %v, want %q", err, tt.problem)
			}
		})
	}
}

func TestProtected(t *testing.T) {
	t.Parallel()
	bad := []string{
		".github/workflows/ci.yml", ".github/CODEOWNERS", ".git/config", ".GIT/config", "../x", "/etc/x", "a/../b",
		"mendwire.yml", "mendwire.yaml", ".mendwire.yml", ".mendwire.yaml",
		".claude/settings.json", "pkg/.claude/settings.json", "docs/CLAUDE.md", ".gitattributes", "sub/.gitattributes", ".gitmodules", ".lfsconfig",
		".cursor/rules/x.mdc", "GEMINI.md", "skills/triage/SKILL.md", ".agents/skills/x/run.py",
		".github/workflows/a\nb.yml", "a\nb/CLAUDE.md",
		".GitHub/workflows/ci.yml", ".Claude/commands/x.md", "docs/claude.md", ".Husky/pre-commit", "Mendwire.yml",
		"AGENT\u017f.md", "S\u212aILL.md", // macOS opens AGENTS.md and SKILL.md for these
		".gitlab-ci.yml", ".gitlab/ci/test.yml", ".gitea/workflows/ci.yaml", ".forgejo/workflows/ci.yaml", ".circleci/config.yml",
		".semaphore/semaphore.yml", ".teamcity/settings.kts", ".cirrus.yml", ".drone.star", "appveyor.yml", ".appveyor.yml",
		".azure-pipelines/ci.yml", "azure-pipelines/release.yml", "azure-pipelines.yaml", ".tekton/pull-request.yaml", "bitbucket-pipelines.yml", "buildspec.yml", "cloudbuild.yaml", "cloudbuild.yml", "cloudbuild.json",
		".buildkite/hooks/pre-command", ".travis.yml", "azure-pipelines-nightly.yml", "services/api/Jenkinsfile", ".woodpecker/test.yaml",
		"web/.husky/pre-commit", ".githooks/post-checkout", "lefthook.yml", "lefthook-local.yml", ".lefthook/pre-push/check.sh",
		".config/lefthook.yml", ".pre-commit-config.yaml", ".zed/tasks.json",
		".vscode/tasks.json", "web/.idea/runConfigurations/all.xml", "app.code-workspace", ".devcontainer/devcontainer.json", ".devcontainer.json",
		"pkg/AGENTS.override.md", ".codex/config.toml", ".gemini/settings.json", ".opencode/plugin/x.ts", ".roo/mcp.json", ".kiro/hooks/x.json",
		".junie/guidelines.md", ".amazonq/mcp.json", ".continue/config.yaml", ".cursorrules", ".aider.conf.yml", "pkg/.mcp.json",
		"CLAUDE.local.md", ".windsurf/hooks.json", ".windsurfrules", "docs/.clinerules", ".clinerules/hooks/TaskStart", "opencode.json",
		"mcp.json", "tools/mcp_config.json", ".qwen/settings.json",
		".npmrc", "web/.npmrc", ".yarnrc", ".yarnrc.yml", "web/.yarn/releases/yarn-4.9.1.cjs", ".yarn/plugins/x.cjs", ".pnpmfile.cjs", "bunfig.toml",
		"api/uv.toml", "pip.conf", "poetry.toml", "pdm.toml", ".cargo/config", "crates/x/.cargo/config.toml", ".bundle/config", "auth.json",
	}
	good := []string{
		"package.json", "src/github/x.go", "docs/readme.md", ".nvmrc", ".gitignore", "Dockerfile", "examples/mendwire.yml",
		".devcontainer/Dockerfile", ".devcontainer/compose.yml", // Mendwire updates the images in these
		"vendor/example.test/x/.travis.yml", "vendor/example.test/x/.pre-commit-config.yaml", // from "go mod vendor", and nothing reads them there
		"src/husky/index.js", "docs/jenkinsfile.md", "src/lefthook.go", "locales/en/auth.json", "azure-pipelines-agent/package-lock.json",
		// Package managers write these in an update.
		"package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "pnpm-workspace.yaml", "pyproject.toml", "uv.lock", "poetry.lock", "pdm.lock",
		"go.mod", "go.sum", "go.work", "go.work.sum", "vendor/modules.txt", "Cargo.toml", "Cargo.lock", "Gemfile", "Gemfile.lock", "composer.json", "composer.lock",
	}
	if got := Protected(slices.Concat(bad, good)); !slices.Equal(got, bad) {
		t.Errorf("got  %q\nwant %q", got, bad)
	}
	for _, pattern := range protected {
		if !slices.ContainsFunc(bad, func(name string) bool { return glob.Match(pattern, glob.FoldCase(name)) }) {
			t.Errorf("no example shows what %s protects", pattern)
		}
	}
}

// The job that writes a bundle runs the code of strangers. They must not be able to report
// a mistake that nobody proved, or to say that all is well when nobody has looked.
func TestAForgedAccessCheckIsRefused(t *testing.T) {
	t.Parallel()
	entry := triage.Entry{File: "orders.js", Line: 3, Text: "router.get(show)", Name: "GET /orders", Who: "the customer"}
	judgement := triage.Judgement{
		Rule: triage.MissingCheck, File: entry.File, Line: entry.Line, Verdict: triage.Real, Reason: "Everybody can read it.",
		Proof:  []triage.Proof{{File: "orders.js", Line: 4, Text: "find(id)"}, {File: "store.js", Line: 2, Text: "SELECT"}},
		Second: &triage.Second{Verdict: triage.Verdict(triage.Real)},
	}
	good := func() Repository {
		access := &triage.Explored{Entries: []triage.Entry{entry}, Judgements: []triage.Judgement{judgement}}
		return Repository{Name: "acme/web", Access: access, Weaknesses: scanner.Weaknesses{Checked: []string{scanner.Access}, Found: access.Mistakes()}}
	}
	for name, tt := range map[string]struct {
		change  func(*Repository)
		problem string
	}{
		"a real one":         {func(*Repository) {}, ""},
		"no answers":         {func(r *Repository) { r.Access, r.Weaknesses.Checked = nil, nil }, "nobody has proved that a check is missing in orders.js:3"},
		"no second look":     {func(r *Repository) { r.Access.Judgements[0].Second = nil }, "nobody has proved"},
		"another line":       {func(r *Repository) { r.Weaknesses.Found[0].Line = 5 }, "nobody has proved that a check is missing in orders.js:5"},
		"other words":        {func(r *Repository) { r.Weaknesses.Found[0].Title = "Click here" }, "nobody has proved"},
		"another address":    {func(r *Repository) { r.Weaknesses.Found[0].URL = "https://example.com" }, "nobody has proved"},
		"a higher severity":  {func(r *Repository) { r.Weaknesses.Found[0].Severity = model.SeverityCritical }, "nobody has proved"},
		"one line as proof":  {func(r *Repository) { r.Access.Judgements[0].Proof = judgement.Proof[:1] }, "needs the whole way as its proof"},
		"done without a run": {func(r *Repository) { r.Access, r.Weaknesses.Found = nil, nil }, "nobody has looked at everything"},
		"done, but not read": {func(r *Repository) { r.Access.Unread = []string{"src"} }, "nobody has looked at everything"},
		"done, but waiting": {func(r *Repository) {
			r.Access.Entries = append(r.Access.Entries, triage.Entry{File: "a.js", Line: 1, Text: "abc", Name: "GET /", Who: "all"})
		}, "nobody has looked at everything"},
	} {
		repository, dir := good(), t.TempDir()
		tt.change(&repository)
		if err := Write(dir, Bundle{Repositories: []Repository{repository}}); err != nil {
			t.Fatal(err)
		}
		if _, err := Read(dir); tt.problem == "" && err != nil || tt.problem != "" && (err == nil || !strings.Contains(err.Error(), tt.problem)) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
