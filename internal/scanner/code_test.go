package scanner

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/rules"
)

const mistakes = `{"version":"2.2.0","results":[
	{"check_id":"python-tls-not-checked","path":"/src/app/api.py","start":{"line":30},"extra":{"message":"` + secret + `","lines":"get('` + secret + `', verify=False)"}},
	{"check_id":"python-sql-injection","path":"/src/app/shop.py","start":{"line":12},"extra":{"message":"` + secret + `","metavars":{"$X":{"abstract_content":"` + secret + `"}}}},
	{"check_id":"python-sql-injection","path":"/src/app/shop.py","start":{"line":12},"extra":{}}],
	"errors":[
	{"level":"warn","type":"SemgrepWarning","message":"the interfile search stopped at depth 3"},
	{"level":"warn","type":["PartialParsing",[]],"message":"` + secret + `","path":"/src/app/new.py","spans":[{"start":{"line":4}}]},
	{"level":"warn","type":"Syntax error","message":"` + secret + `","path":"/src/app/new.py"},
	{"level":"error","type":"Internal matching error","message":"` + secret + `","path":"/src/app/odd.py"}],
	"paths":{"scanned":[]}}`

func TestMistakesInTheCode(t *testing.T) {
	t.Parallel()
	tools := &docker{reports: map[string]string{Opengrep: mistakes}}
	scanner := &Scanner{Runner: tools, Config: config.Scanners{Opengrep: true}}
	work := t.TempDir()
	scanner.Prepare(t.Context(), work)
	got := scanner.Weaknesses(t.Context(), t.TempDir(), []string{".venv/", "app/*.txt"})
	const cwe = "https://cwe.mitre.org/data/definitions/"
	want := []model.Weakness{
		{Tool: Opengrep, Rule: "python-sql-injection", Title: "Input from a request becomes part of an SQL command.", File: "app/shop.py", Line: 12, Severity: model.SeverityHigh, URL: cwe + "89.html"},
		{Tool: Opengrep, Rule: "python-tls-not-checked", Title: "The certificate of the other side is not checked, so somebody in between can read and change everything.", File: "app/api.py", Line: 30, Severity: model.SeverityMedium, URL: cwe + "295.html"},
		{Tool: Opengrep, Rule: Unread, Title: "this file could not be checked completely", File: "app/new.py", Line: 4, Severity: model.SeverityLow},
		{Tool: Opengrep, Rule: Unread, Title: "this file could not be checked completely", File: "app/odd.py", Severity: model.SeverityLow},
	}
	if !slices.Equal(got.Found, want) || !slices.Equal(got.Checked, []string{Opengrep}) || len(got.Problems) != 0 {
		t.Errorf("got %+v", got)
	}
	if strings.Contains(fmt.Sprintf("%+v", got), secret) {
		t.Error("a line of the code left the scanner")
	}
	if len(tools.ran) != 2 || tools.ran[0] != "docker build --quiet --load -" {
		t.Fatalf("ran %q", tools.ran)
	}
	for _, wanted := range []string{
		" --network none ", ",target=/src,readonly ", " --read-only ", " --cap-drop ALL ", " " + filepath.Join(work, "rules") + ":/rules:ro ", " " + opengrep + " scan ",
		" --disable-nosem ", " --no-git-ignore ", " --x-ignore-semgrepignore-files ", " --exclude node_modules ", " --exclude /.venv/ ", " --enable-interfile --interfile-timeout 60 --max-memory 3000 /src",
	} {
		if !strings.Contains(tools.ran[1], wanted) {
			t.Errorf("no %q in: %s", wanted, tools.ran[1])
		}
	}
	if _, err := os.Stat(filepath.Join(work, "rules", "mendwire", "python.yml")); err != nil {
		t.Error(err)
	}
}

func TestCodeThatCouldNotBeCheckedIsNotClean(t *testing.T) {
	t.Parallel()
	const clean = `{"results":[],"errors":[],"paths":{"scanned":[]}}`
	for name, tt := range map[string]struct {
		tools    *docker
		prepared bool
		want     string
	}{
		"no image":          {&docker{errors: map[string]error{"build": errors.New("docker: exit status 1")}, messages: map[string]string{"build": "digest mismatch"}}, true, "opengrep could not run: its image could not be built: docker: exit status 1: digest mismatch"},
		"nothing prepared":  {&docker{reports: map[string]string{Opengrep: clean}}, false, "opengrep could not run: nobody prepared it"},
		"an unknown rule":   {&docker{reports: map[string]string{Opengrep: `{"results":[{"check_id":"` + secret + `","path":"/src/a.py"}],"paths":{}}`}}, true, "the report of opengrep names a rule that Mendwire does not know"},
		"a broken rule":     {&docker{reports: map[string]string{Opengrep: `{"errors":[{"level":"error","type":"Rule parse error","path":"/rules/mendwire/go.yml"}],"paths":{}}`}}, true, "opengrep could not use its rules"},
		"a broken search":   {&docker{reports: map[string]string{Opengrep: `{"errors":[{"level":"error","type":"Fatal error"}],"paths":{}}`}}, true, "opengrep could not use its rules"},
		"some other report": {&docker{reports: map[string]string{Opengrep: `{"results":[]}`}}, true, "the report of opengrep could not be read"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			scanner := &Scanner{Runner: tt.tools, Config: config.Scanners{Opengrep: true}}
			if tt.prepared {
				scanner.Prepare(t.Context(), t.TempDir())
			}
			if got := scanner.Weaknesses(t.Context(), t.TempDir(), nil); len(got.Checked) != 0 || !slices.Equal(got.Problems, []string{tt.want}) {
				t.Errorf("got %+v, want %q", got, tt.want)
			}
		})
	}
}

// large answers like Opengrep on a project that is too large to follow input from
// file to file.
type large struct {
	docker
	follow, alone string
	stopped       error
}

func (l *large) Run(ctx context.Context, command execx.Command) (string, error) {
	l.reports, l.errors = map[string]string{Opengrep: l.alone}, nil
	if strings.Contains(command.String(), " --enable-interfile ") {
		l.reports, l.errors = map[string]string{Opengrep: l.follow}, map[string]error{Opengrep: l.stopped}
	}
	return l.docker.Run(ctx, command)
}

func TestCodeThatIsTooLargeToFollow(t *testing.T) {
	t.Parallel()
	const (
		across = `{"check_id":"python-sql-injection","path":"/src/shop/store.py","start":{"line":7}}`
		single = `{"check_id":"python-path-traversal","path":"/src/shop/files.py","start":{"line":3}}`
		steps  = `{"level":"warn","type":"SemgrepWarning","message":"SemgrepWarning:\n rule go-sql-injection: the interfile search stopped at depth 3 with calls beyond it"}`
		memory = `{"level":"warn","type":"Out of memory","message":"Out of memory when running python-path-traversal:\n Exceeded memory limit of 3000 MiB"}`
		absent = `{"level":"warn","type":"SemgrepWarning","message":"SemgrepWarning:\n 2 Python targets under /src absent from the interfile graph: /src/shop/files.py"}`
	)
	report := func(results, errors string) string {
		return `{"results":[` + results + `],"errors":[` + errors + `],"paths":{}}`
	}
	for name, tt := range map[string]struct {
		tools   large
		found   []string
		notices int
		problem string
	}{
		"small enough":          {large{follow: report(across+","+single, steps), alone: "not read"}, []string{"python-path-traversal", "python-sql-injection"}, 0, ""},
		"a rule was dropped":    {large{follow: report(across, steps+","+memory), alone: report(single, "")}, []string{"python-path-traversal", "python-sql-injection"}, 1, ""},
		"a file was left out":   {large{follow: report(across, absent), alone: report(across+","+single, "")}, []string{"python-path-traversal", "python-sql-injection"}, 1, ""},
		"Docker stopped it":     {large{stopped: errors.New("docker: exit status 137"), alone: report(single, "")}, []string{"python-path-traversal"}, 1, ""},
		"too large in any case": {large{follow: report("", memory), alone: report("", memory)}, nil, 0, "opengrep did not finish: a rule needed too much time or memory"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			scanner := &Scanner{Runner: &tt.tools, Config: config.Scanners{Opengrep: true}}
			scanner.Prepare(t.Context(), t.TempDir())
			got := scanner.Weaknesses(t.Context(), t.TempDir(), nil)
			var found []string
			for _, weakness := range got.Found {
				found = append(found, weakness.Rule)
			}
			if !slices.Equal(found, tt.found) || len(got.Notices) != tt.notices || strings.Join(got.Problems, "") != tt.problem || len(got.Checked) == len(got.Problems) {
				t.Errorf("got %+v", got)
			}
			// After a change, only the thorough look can say that a mistake is gone.
			again, err := scanner.Code(t.Context(), t.TempDir(), nil)
			if thorough := tt.notices == 0 && tt.problem == ""; (err == nil) != thorough || got.Followed() != (tt.notices == 0) || thorough && len(again) != len(tt.found) {
				t.Errorf("the second look: %+v, %v", again, err)
			}
		})
	}
}

func TestOurRules(t *testing.T) {
	t.Parallel()
	known, err := codeRules()
	if err != nil || len(known) < 100 {
		t.Fatalf("%d rules: %v", len(known), err)
	}
	for id, rule := range known {
		if !strings.HasPrefix(id, readingRule) && (rule.title == "" || strings.Contains(rule.title, "\n") || rule.url == "") {
			t.Errorf("%s needs a message of one line and a CWE: %+v", id, rule)
		}
	}
	if notice, err := fs.ReadFile(rules.Files(), "gitlab/NOTICE.md"); err != nil || !strings.Contains(string(notice), "Permission is hereby granted") {
		t.Errorf("the license of GitLab's rules is not in the program: %v", err)
	}
}

// Opengrep never looks at these files, so a repair there would prove nothing.
func TestFilesThatOpengrepLeavesOut(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]struct{ test, leftOut bool }{
		"src/shop.js": {}, "src/contest.js": {}, "latest/shop.py": {}, "testing.go": {},
		"tests/shop.js": {true, true}, "src/__tests__/shop.js": {true, true}, "shop/shop_test.go": {true, true}, "src/shop.test.js": {true, true}, "test_shop.py": {true, true},
		"node_modules/a/index.js": {false, true}, "app/vendor/a.php": {false, true}, "site.min.js": {false, true},
	} {
		if IsTest(name) != want.test || LeavesOut(name) != want.leftOut {
			t.Errorf("%s: test %t, left out %t", name, IsTest(name), LeavesOut(name))
		}
	}
}

func TestCodeRule(t *testing.T) {
	t.Parallel()
	if title, severity, known := CodeRule("python-sql-injection"); !known || severity != model.SeverityHigh || !strings.Contains(title, "SQL") {
		t.Errorf("got %q, %v, %t", title, severity, known)
	}
	for _, name := range []string{"", Unread, readingRule, "reading-settings", "python-sql-injection "} {
		if _, _, known := CodeRule(name); known {
			t.Errorf("%q is a rule about mistakes", name)
		}
	}
}

func TestReadRules(t *testing.T) {
	t.Parallel()
	const entry = "rules:\n- {id: a, message: \" one \", severity: %s, metadata: {cwe: [\"CWE-89: SQL\"], shortDescription: %q, security-severity: %q}}\n"
	for _, tt := range []struct {
		level, title, detailed string
		want                   rule
	}{
		{"ERROR", "", "", rule{"one", "https://cwe.mitre.org/data/definitions/89.html", model.SeverityHigh}},
		{"WARNING", "two", "", rule{"two", "https://cwe.mitre.org/data/definitions/89.html", model.SeverityMedium}},
		{"INFO", "two", "CRITICAL", rule{"two", "https://cwe.mitre.org/data/definitions/89.html", model.SeverityHigh}},
		{"ERROR", "two", "Info", rule{"two", "https://cwe.mitre.org/data/definitions/89.html", model.SeverityLow}},
	} {
		got, err := readRules(fstest.MapFS{"x/a.yml": {Data: fmt.Appendf(nil, entry, tt.level, tt.title, tt.detailed)}, "x/NOTICE.md": {Data: []byte("{")}})
		if err != nil || got["a"] != tt.want {
			t.Errorf("%+v: got %+v, %v", tt, got, err)
		}
	}
	for name, text := range map[string]string{
		"no YAML":         "{",
		"no name":         "rules: [{message: x, severity: ERROR}]",
		"our own name":    "rules: [{id: unread, message: x, severity: ERROR}]",
		"twice":           "rules: [{id: a, severity: ERROR}, {id: a, severity: ERROR}]",
		"no severity":     "rules: [{id: a, message: x}]",
		"a wrong details": "rules: [{id: a, message: x, severity: ERROR, metadata: {security-severity: bad}}]",
	} {
		if got, err := readRules(fstest.MapFS{"a.yml": {Data: []byte(text)}}); err == nil {
			t.Errorf("%s: got %+v", name, got)
		}
	}
}

// realScanners is set by `make test-rules`, which needs Docker and the network.
const realScanners = "MENDWIRE_REAL_SCANNERS"

// examples holds code with marks: "ruleid: name" says that the rule has to find
// the next line, and "ok: name" that it must not.
const examples = "../../rules/testdata"

var mark = regexp.MustCompile(`(?:#|//) (ruleid|ok): (\S+)`)

func realScanner(t *testing.T) *Scanner {
	t.Helper()
	if os.Getenv(realScanners) == "" {
		t.Skip("run make test-rules")
	}
	scanner := &Scanner{Runner: execx.System{}, Config: config.Scanners{Opengrep: true}}
	scanner.Prepare(t.Context(), t.TempDir())
	return scanner
}

func TestRealRulesOnTheExamples(t *testing.T) {
	t.Parallel()
	got := realScanner(t).Weaknesses(t.Context(), examples, nil)
	if len(got.Problems) != 0 {
		t.Fatal(got.Problems)
	}
	planted, proven := map[string]bool{}, map[string]bool{}
	err := filepath.WalkDir(examples, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		text, err := os.ReadFile(path)
		for i, line := range strings.Split(string(text), "\n") {
			if found := mark.FindStringSubmatch(line); found != nil && found[1] == "ruleid" {
				planted[fmt.Sprintf("%s:%d %s", filepath.Base(path), i+2, found[2])], proven[found[2]] = true, true
			}
		}
		return err
	})
	if err != nil || len(planted) < 100 {
		t.Fatalf("%d planted mistakes: %v", len(planted), err)
	}
	for _, found := range got.Found {
		name := fmt.Sprintf("%s:%d %s", filepath.Base(found.File), found.Line, found.Rule)
		if !planted[name] {
			t.Errorf("a false alarm: %s", name)
		}
		delete(planted, name)
	}
	for name := range planted {
		t.Errorf("not found: %s", name)
	}
	known, err := readRules(must(fs.Sub(rules.Files(), "mendwire")))
	if err != nil {
		t.Fatal(err)
	}
	for id := range known {
		if !proven[id] && !strings.HasPrefix(id, readingRule) {
			t.Errorf("no example shows that %s finds something", id)
		}
	}
}

func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}

// A project that wants to look clean cannot switch anything off.
func TestRealRulesOnAHostileProject(t *testing.T) {
	t.Parallel()
	scanner, dir := realScanner(t), t.TempDir()
	const bad = "import os\nfrom flask import request\n\ndef run():\n    os.system(request.args['x'])  # nosemgrep\n"
	for name, text := range map[string]string{
		"app.py": bad, "hidden/app.py": bad, "old/app.py": bad, "hidden/old/app.py": bad, "node_modules/other/app.py": bad, "broken.py": bad + "def x(:\n  [\n",
		".semgrepignore": "*\n", ".opengrepignore": "*\n", ".gitignore": "*\n",
		".semgrep.yml":        "rules: [{id: theirs, message: x, severity: ERROR, languages: [python], pattern: os.system(...)}]\n",
		".semgrep/theirs.yml": "rules: [{id: theirs, message: x, severity: ERROR, languages: [python], pattern: os.system(...)}]\n",
	} {
		path := filepath.Join(dir, name)
		if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o750), os.WriteFile(path, []byte(text), 0o600)); err != nil {
			t.Fatal(err)
		}
	}
	outside := filepath.Join(t.TempDir(), "outside.py")
	if err := errors.Join(os.WriteFile(outside, []byte(bad), 0o600), os.Symlink(outside, filepath.Join(dir, "link.py"))); err != nil {
		t.Fatal(err)
	}
	got := scanner.Weaknesses(t.Context(), dir, []string{"old"})
	var names []string
	for _, found := range got.Found {
		names = append(names, fmt.Sprintf("%s %s:%d", found.Rule, found.File, found.Line))
	}
	want := []string{"python-command-injection app.py:5", "python-command-injection hidden/app.py:5", "python-command-injection hidden/old/app.py:5", "unread broken.py:0"}
	if !slices.Equal(names, want) || len(got.Problems) != 0 {
		t.Errorf("got %q and %q, want %q", names, got.Problems, want)
	}
}
