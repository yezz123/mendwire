package publish

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/gittest"
	"github.com/yezz123/mendwire/internal/triage"
)

const (
	shopFile   = "src/shop.js"
	shopTest   = "tests/shop.test.js"
	unsafeShop = "db.query(`SELECT ${request.query.id}`)\n"
	safeShop   = "db.query('SELECT $1', [request.query.id])\n"
)

// shop is a scenario with a mistake in the code.
type shop struct{ *scenario }

func newShop(t *testing.T) shop {
	t.Helper()
	s := shop{newScenario(t)}
	s.publisher.Config.Scanners = config.Scanners{Opengrep: true, FixCode: true}
	s.publisher.Config.Agent.Enabled = true
	s.publisher.Config.Triage.Mode = config.TriageSuggest
	gittest.Write(t, s.origin, shopFile, unsafeShop)
	gittest.Write(t, s.origin, "tests/old.test.js", "old()\n")
	gittest.Commit(t, s.origin)
	return s
}

// repair is what a run says about a change with these files.
func (s shop) repair(files map[string]string) bundle.CodeRepair {
	s.t.Helper()
	made := bundle.CodeRepair{
		Rule: "javascript-sql-injection", File: shopFile, Lines: []int{1}, Tests: []string{shopTest},
		Output: "AssertionError: got every shoe", Agent: &bundle.Agent{Model: "acme/large", Attempts: 2, Changed: true, Summary: "The id is a parameter now, @octocat. Closes #1."},
	}
	made.Patch = made.PatchFor("acme/web")
	s.change(func(dir string) {
		for name, text := range files {
			gittest.Write(s.t, dir, name, text)
		}
	})
	if err := os.Rename(filepath.Join(s.dir, patchFile), filepath.Join(s.dir, made.Patch)); err != nil {
		s.t.Fatal(err)
	}
	return made
}

func (s shop) good() bundle.CodeRepair {
	s.t.Helper()
	return s.repair(map[string]string{shopFile: safeShop, shopTest: "test('one shoe')\n"})
}

// publishAt goes the whole way of a bundle, with its checks.
func (s shop) publishAt(started time.Time, repair bundle.CodeRepair) ([]Result, error) {
	s.t.Helper()
	repository := bundle.Repository{Name: "acme/web", CodeRepairs: []bundle.CodeRepair{repair}}
	for _, line := range repair.Lines {
		repository.Judged.Judgements = append(repository.Judged.Judgements, triage.Judgement{
			Rule: "opengrep/" + repair.Rule, File: repair.File, Line: line, Verdict: triage.Real, Reason: "The id comes from the address, and nothing checks it.",
			Proof: []triage.Proof{{File: "src/web.js", Line: 7, Text: "app.get("}},
		})
	}
	if err := bundle.Write(s.dir, bundle.Bundle{StartedAt: started, Repositories: []bundle.Repository{repository}}); err != nil {
		s.t.Fatal(err)
	}
	results, err := bundle.Read(s.dir)
	if err != nil {
		return nil, err
	}
	return s.publisher.RepairCode(context.Background(), s.dir, results)
}

func (s shop) publish(repair bundle.CodeRepair) Result {
	s.t.Helper()
	results, err := s.publishAt(time.Time{}, repair)
	if err != nil || len(results) != 1 {
		s.t.Fatalf("results %+v, %v", results, err)
	}
	return results[0]
}

func TestCodePullRequestLifecycle(t *testing.T) {
	t.Parallel()
	s := newShop(t)
	result := s.publish(s.good())
	s.want(result, StatusCreated, "")
	pull := s.server.Pulls[0]
	if !pull.Draft || !strings.HasPrefix(pull.Head.Ref, "mendwire/code/javascript-sql-injection-") || pull.Title != "[mendwire] Repair javascript-sql-injection in src/shop.js" || result.Change != "" {
		t.Errorf("pull request %+v, result %+v", pull, result)
	}
	for _, want := range []string{
		"**An agent wrote this change, so read every line before you merge it.**", "[src/shop.js:1](https://github.com/acme/web/blob/", "nothing checks it",
		"[src/web.js:7](", "`acme/large`", "`tests/shop.test.js` fails without the change", "got every shoe", "Nobody has checked this yet", "never merges",
	} {
		if !strings.Contains(pull.Body, want) {
			t.Errorf("missing %q in:\n%s", want, pull.Body)
		}
	}
	for _, never := range []string{" @octocat", "Closes #1"} { // GitHub would tell somebody, or close an issue
		if strings.Contains(pull.Body, never) {
			t.Errorf("%q is in:\n%s", never, pull.Body)
		}
	}
	made := s.server.Commits[pull.Head.SHA]
	if made.Files[shopFile] != safeShop || len(made.Files) != 2 || strings.Contains(made.Message, "shop") {
		t.Errorf("commit = %+v", made)
	}

	s.want(s.publish(s.good()), StatusUnchanged, "")
	better := s.repair(map[string]string{shopFile: "// one shoe\n" + safeShop, shopTest: "test('one shoe')\n"})
	s.want(s.publish(better), StatusUpdated, "")

	pull.State = "closed"
	s.want(s.publish(s.good()), StatusSkipped, "was closed")
	if len(s.server.Pulls) != 1 {
		t.Errorf("%d pull requests", len(s.server.Pulls))
	}
	// The run knows that too, and then has no patch.
	skipped := s.good()
	skipped.Patch, skipped.Skipped = "", "a pull request with this repair was closed"
	if result := s.publish(skipped); result.URL != pull.URL || !result.Closed || result.Status != StatusSkipped {
		t.Errorf("result = %+v", result)
	}
}

func TestAPublicRepositoryGetsNoPullRequestForItsCode(t *testing.T) {
	t.Parallel()
	for name, prepare := range map[string]func(shop){
		"public":         func(s shop) { s.server.Private = false },
		"nobody can say": func(s shop) { s.server.Refuse = func(r *http.Request) bool { return r.URL.Path == "/repos/acme/web" } },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newShop(t)
			s.publisher.Config.Tracker.Repository = "acme/security"
			prepare(s)
			result := s.publish(s.good())
			s.want(result, StatusSkipped, "the repair is only in the tracking issue")
			if !strings.Contains(result.Change, "+"+strings.TrimSpace(safeShop)) || s.server.Writes != 0 {
				t.Errorf("result %+v after %d writes", result, s.server.Writes)
			}
		})
	}
}

// The run job executes code of strangers, so its results can say anything.
func TestOnlyARepairGetsAPullRequest(t *testing.T) {
	t.Parallel()
	test := "test('one shoe')\n"
	for name, tt := range map[string]struct {
		files  map[string]string
		repair func(*bundle.CodeRepair)
		config func(*config.Config)
		want   string
	}{
		"a workflow":              {files: map[string]string{shopFile: safeShop, shopTest: test, ".github/workflows/ci.yml": "on: push\n"}, want: "protected files"},
		"a list of packages":      {files: map[string]string{shopFile: safeShop, shopTest: test, "package.json": "{}\n"}, want: "must not touch package.json"},
		"an old test":             {files: map[string]string{shopFile: safeShop, shopTest: test, "tests/old.test.js": "\n"}, want: "must not touch tests/old.test.js"},
		"an old test as new":      {files: map[string]string{shopFile: safeShop, "tests/old.test.js": "\n"}, repair: func(r *bundle.CodeRepair) { r.Tests = []string{"tests/old.test.js"} }, want: "must not touch tests/old.test.js"},
		"code of others":          {files: map[string]string{shopFile: safeShop, shopTest: test, "vendor/db.js": unsafeShop}, want: "must not touch vendor/db.js"},
		"a file that is left out": {files: map[string]string{shopFile: safeShop, shopTest: test, "docs/db.js": unsafeShop}, config: func(c *config.Config) { c.ExcludePaths = []string{"docs"} }, want: "must not touch docs/db.js"},
		"no test":                 {files: map[string]string{shopFile: safeShop}, want: "not a repair with its test"},
		"only a test":             {files: map[string]string{shopTest: test}, want: "not a repair with its test"},
		"accepted since the run": {files: map[string]string{shopFile: safeShop, shopTest: test}, config: func(c *config.Config) {
			c.Ignore = []config.Ignore{{ID: "opengrep/javascript-sql-injection", Reason: "fine"}}
		}, want: "now leaves this mistake out"},
		"excluded since the run": {files: map[string]string{shopFile: safeShop, shopTest: test}, config: func(c *config.Config) { c.ExcludePaths = []string{"src"} }, want: "now leaves this mistake out"},
		"over the limit":         {files: map[string]string{shopFile: safeShop, shopTest: test}, config: func(c *config.Config) { c.Limits.PullRequests = 0 }, want: "over the limit"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newShop(t)
			repair := s.repair(tt.files)
			if tt.repair != nil {
				tt.repair(&repair)
			}
			if tt.config != nil {
				tt.config(&s.publisher.Config)
			}
			if result := s.publish(repair); !strings.Contains(result.Reason, tt.want) || s.server.Writes != 0 {
				t.Errorf("result %+v after %d writes", result, s.server.Writes)
			}
		})
	}
	t.Run("turned off since the run", func(t *testing.T) {
		t.Parallel()
		s := newShop(t)
		s.publisher.Config.Scanners.FixCode = false
		if results, err := s.publishAt(time.Time{}, s.good()); len(results) > 0 || err != nil || s.server.Writes != 0 {
			t.Errorf("results %+v, %v", results, err)
		}
	})
	t.Run("a name with a command", func(t *testing.T) {
		t.Parallel()
		if title := codeTitle(bundle.CodeRepair{Rule: "javascript-sql-injection", File: "src/[skip ci].js"}); title != "[mendwire] Repair javascript-sql-injection" {
			t.Errorf("title = %q", title)
		}
	})
}
