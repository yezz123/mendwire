package workflow

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/gittest"
)

// The commits that the tags of the tests point to.
const (
	four = "4444444444444444444444444444444444444444"
	five = "5555555555555555555555555555555555555555"
	six  = "6666666666666666666666666666666666666666"
)

func testTags() *Tags {
	return &Tags{List: func(_ context.Context, repository string) (map[string]string, error) {
		switch repository {
		case "acme/private":
			return nil, errors.New("the repository was not found")
		case "acme/moving":
			return map[string]string{"refs/tags/v4": four, "refs/heads/v4": five}, nil
		}
		return map[string]string{
			"refs/heads/main": six,
			"refs/tags/v4":    four, "refs/tags/v4.2": four, "refs/tags/v4.2.2": four, "refs/tags/v4.2.2-rc.1": four, "refs/tags/v4.1.9": five,
			"refs/tags/v5": five, "refs/tags/v5.10.0": five, "refs/tags/v5.9.0": five, "refs/tags/v50.0.0": five,
			"refs/tags/6.0.1": six, "refs/tags/v7": "short",
		}, nil
	}}
}

// problems reads a workflow in which "!" and a rule at the end of a line mark
// what zizmor found there.
func problems(marked string) (text string, found []Problem) {
	var lines []string
	for i, line := range strings.Split(marked, "\n") {
		line, rules, _ := strings.Cut(line, " !")
		for rule := range strings.FieldsSeq(rules) {
			found = append(found, Problem{map[string]string{"pin": Unpinned, "key": Credentials, "all": Permissions}[rule], i + 1})
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n"), found
}

func TestRepairs(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, before, after string
		reason              string // of the first problem that is left
	}{
		{
			"every kind at once",
			`name: CI !all
on: [push]

# These run for each change.
jobs:
  test: !all
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4 !pin key
      - name: Go
        uses: actions/setup-go@v5 # the toolchain !pin
        with:
          go-version: "1.27"
      - run: go test ./...
  lint: !all
    runs-on: ubuntu-latest
    steps:
      - name: Get the code !key
        uses: "actions/checkout@v4.2" # v4.2 !pin
        with: # all of it
          # for the version
          fetch-depth: 0
      - uses: actions/cache/restore@6.0.1 !pin
`,
			`name: CI
on: [push]

permissions:
  contents: read

# These run for each change.
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@` + four + ` # v4.2.2
        with:
          persist-credentials: false
      - name: Go
        uses: actions/setup-go@` + five + ` # v5.10.0 # the toolchain
        with:
          go-version: "1.27"
      - run: go test ./...
  lint:
    runs-on: ubuntu-latest
    steps:
      - name: Get the code
        uses: "actions/checkout@` + four + `" # v4.2.2
        with: # all of it
          persist-credentials: false
          # for the version
          fetch-depth: 0
      - uses: actions/cache/restore@` + six + ` # 6.0.1
`, "",
		},
		{
			"permissions that are missing",
			"on: push\n\n# These run for each change.\n# Always.\njobs: !all\n  test: !all\n    steps:\n      - run: make test\n  own:\n    permissions:\n      issues: write\n    steps:\n      - run: git push\n",
			"on: push\n\npermissions:\n  contents: read\n\n# These run for each change.\n# Always.\njobs:\n  test:\n    steps:\n      - run: make test\n  own:\n    permissions:\n      issues: write\n    steps:\n      - run: git push\n",
			"the workflow names its permissions",
		},
		{
			"no empty line above the jobs",
			"on: push !all\njobs:\n  test:\n    steps:\n      - run: make test\n",
			"on: push\npermissions:\n  contents: read\njobs:\n  test:\n    steps:\n      - run: make test\n", "",
		},
		{
			"the jobs come first",
			"jobs: !all\n  test:\n    steps:\n      - run: make test\non: push\n",
			"permissions:\n  contents: read\njobs:\n  test:\n    steps:\n      - run: make test\non: push\n", "",
		},
		{
			"all permissions",
			"on: push\npermissions: write-all !all\njobs:\n  test:\n    permissions: \"read-all\" !all\n    steps:\n      - run: make test\n",
			"on: push\npermissions:\n  contents: read\njobs:\n  test:\n    permissions:\n      contents: read\n    steps:\n      - run: make test\n", "",
		},
		{
			"another workflow",
			"on: push\njobs:\n  call:\n    uses: acme/shared/.github/workflows/build.yml@v4 !pin\n",
			"on: push\njobs:\n  call:\n    uses: acme/shared/.github/workflows/build.yml@" + four + " # v4.2.2\n", "",
		},
		{
			"line ends of Windows",
			"on: push\r\n# all\r\njobs:\r\n  test:\r\n    steps:\r\n      # get it\r\n      - uses: actions/checkout@v4 !pin key\r\n",
			"on: push\r\n# all\r\njobs:\r\n  test:\r\n    steps:\r\n      # get it\r\n      - uses: actions/checkout@" + four + " # v4.2.2\r\n        with:\r\n          persist-credentials: false\r\n", "",
		},
		{
			"a list without a step to the right, and no line at the end",
			"---\non: push\njobs:\n  test:\n    steps:\n    - with:\n        fetch-depth: 0\n      uses: actions/checkout@v4 !key",
			"---\non: push\njobs:\n  test:\n    steps:\n    - with:\n        persist-credentials: false\n        fetch-depth: 0\n      uses: actions/checkout@v4", "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			text, found := problems(strings.ReplaceAll(tt.before, "\r\n", "\n"))
			if strings.Contains(tt.before, "\r") {
				text = strings.ReplaceAll(text, "\n", "\r\n")
			}
			got, err := Fix(t.Context(), []byte(text), found, testTags())
			if err != nil {
				t.Fatal(err)
			}
			if string(got.Content) != tt.after {
				t.Errorf("got:\n%s\nwant:\n%s\nleft: %+v", got.Content, tt.after, got.Left)
			}
			if tt.reason == "" && len(got.Left) > 0 || tt.reason != "" && (len(got.Left) == 0 || !strings.Contains(got.Left[0].Reason, tt.reason)) {
				t.Errorf("left: %+v", got.Left)
			}
			if len(got.Solved)+len(got.Left) != len(found) {
				t.Errorf("%d problems, %d solved, %d left", len(found), len(got.Solved), len(got.Left))
			}
			again, err := Fix(t.Context(), []byte(text), got.Solved, testTags())
			if err != nil || string(again.Content) != string(got.Content) || len(again.Left) > 0 {
				t.Errorf("the solved problems alone give another file: %v\n%s", err, again.Content)
			}
		})
	}
}

func TestAPersonDecidesWhatIsNotClear(t *testing.T) {
	t.Parallel()
	const top, steps = "on: push\njobs:\n  a:\n", "    steps:\n"
	tests := map[string]struct{ text, reason string }{
		"a branch":                {top + steps + "      - uses: acme/action@main !pin\n", "main is not a version"},
		"a branch like a version": {top + steps + "      - uses: acme/moving@v4 !pin\n", "v4 is a branch"},
		"no such tag":             {top + steps + "      - uses: acme/action@v9 !pin\n", "has no tag v9"},
		"a strange tag":           {top + steps + "      - uses: acme/action@v7 !pin\n", "does not point to a commit"},
		"a private action":        {top + steps + "      - uses: acme/private@v4 !pin\n", "was not found"},
		"an image":                {top + steps + "      - uses: docker://alpine:3 !pin\n", "no version"},
		"no action":               {top + steps + "      - run: ls !pin\n", "no action"},
		"in a script":             {top + steps + "      - run: |\n          uses: actions/checkout@v4 !pin\n", "no action"},
		"only by its tag":         {top + "    uses: slsa-framework/slsa-github-generator/.github/workflows/go.yml@v4 !pin\n", "by its tag"},
		"in one line":             {top + "    steps: [{uses: actions/checkout@v4}] !pin\n", "written in a way"},
		"on two lines":            {top + steps + "      - uses:\n          actions/checkout@v4 !pin\n", "no action"},

		"the key is used by a script":  {top + steps + "      - uses: actions/checkout@v4 !key\n      - run: |\n          git add .\n          git push\n", "uses Git with a server"},
		"the key is used by an action": {top + steps + "      - uses: actions/checkout@v4 !key\n      - uses: acme/commit@v4\n", "nobody has looked at what acme/commit needs"},
		"a local action":               {top + steps + "      - uses: actions/checkout@v4 !key\n      - uses: ./.github/actions/x\n", "nobody has looked"},
		"a release":                    {top + steps + "      - uses: actions/checkout@v4 !key\n      - run: make release\n", "seems to publish"},
		"the key stays on purpose":     {top + steps + "      - uses: actions/checkout@v4 !key\n        with:\n          persist-credentials: true\n", "itself"},
		"a key of its own":             {top + steps + "      - uses: actions/checkout@v4 !key\n        with:\n          token: x\n", "a key of its own"},
		"an old checkout":              {top + steps + "      - uses: actions/checkout@v1 !key\n", "cannot do without"},
		"with in one line":             {top + steps + "      - uses: actions/checkout@v4 !key\n        with: {fetch-depth: 0}\n", "written in a way"},
		"with nothing":                 {top + steps + "      - uses: actions/checkout@v4 !key\n        with:\n", "written in a way"},

		"the token is used":       {top + steps + "      - run: ./x\n        env:\n          T: ${{ github.token }} !all\n", "names its permissions"},
		"the token is used, too":  {"on: push !all\njobs:\n  a:\n    steps:\n      - run: ./x\n        env:\n          T: ${{ secrets.GITHUB_TOKEN }}\n", "uses its token"},
		"all secrets are used":    {"on: push !all\njobs:\n  a:\n    steps:\n      - run: ./x\n        env:\n          T: ${{ toJSON(secrets) }}\n", "uses its token"},
		"other workflows call it": {"on: [workflow_call] !all\njobs:\n  a:\n    steps:\n      - run: ls\n", "other workflows call"},
		"called with settings":    {"on: !all\n  workflow_call:\n    inputs: {}\njobs:\n  a:\n    steps:\n      - run: ls\n", "other workflows call"},
		"it calls another":        {"on: push !all\njobs:\n  a:\n    uses: ./.github/workflows/b.yml\n", "calls another workflow"},
		"an unknown action":       {"on: push !all\njobs:\n  a:\n    steps:\n      - uses: actions/stale@v4\n", "nobody has looked"},
		"a push":                  {"on: push\npermissions: write-all !all\njobs:\n  a:\n    steps:\n      - run: git push\n", "uses Git with a server"},
		"single permissions":      {"on: push\npermissions:\n  contents: write !all\njobs:\n  a:\n    steps:\n      - run: ls\n", "names its permissions"},
		"a person said why":       {"on: push\npermissions: write-all # for the wiki !all\njobs:\n  a:\n    steps:\n      - run: ls\n", "written in a way"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			text, found := problems(tt.text)
			got, err := Fix(t.Context(), []byte(text), found, testTags())
			if err != nil {
				t.Fatal(err)
			}
			if len(got.Left) != 1 || !strings.Contains(got.Left[0].Reason, tt.reason) || string(got.Content) != text || len(got.Done) > 0 {
				t.Errorf("left %+v, done %+v:\n%s", got.Left, got.Done, got.Content)
			}
		})
	}
	if got, err := Fix(t.Context(), []byte("on: push\njobs:\n  a:\n    steps: []\n"), []Problem{{"template-injection", 1}}, testTags()); err != nil || len(got.Left) != 1 {
		t.Errorf("a rule without a repair: %+v, %v", got, err)
	}
}

// What one line means must not depend on another one.
func TestAFileThatIsHardToReadStays(t *testing.T) {
	t.Parallel()
	for name, text := range map[string]string{
		"an anchor":            "on: push\njobs:\n  a: &a\n    steps: []\n  b: *a\n",
		"a merge":              "on: push\njobs:\n  a:\n    <<: {x: 1}\n    steps: []\n",
		"a tag":                "on: push\njobs: !!map\n  a:\n    steps: []\n",
		"two documents":        "on: push\njobs:\n  a:\n    steps: []\n---\non: push\n",
		"a document that ends": "on: push\njobs:\n  a:\n    steps: []\n...\n",
		"mixed line ends":      "on: push\r\njobs:\n  a:\n    steps: []\n",
		"a lone return":        "on: push\rjobs:\n  a:\n    steps: []\n",
		"the same key twice":   "on: push\njobs:\n  a:\n    steps: []\njobs:\n  a:\n    steps: []\n",
		"no jobs":              "on: push\n",
		"nothing":              "",
		"not YAML":             "on: [\n",
		"not text":             "on: \xff\n",
		"a mark at the start":  "\uFEFFon: push\njobs:\n  a:\n    steps: []\n",
		"too deep":             strings.Repeat("[", 100_000),
		"too long":             "#" + strings.Repeat("x", maxSize),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got, err := Fix(t.Context(), []byte(text), []Problem{{Permissions, 1}}, testTags()); err == nil {
				t.Errorf("changed to:\n%s\nleft: %+v", got.Content, got.Left)
			}
		})
	}
}

func TestTheTagsAreAskedOnce(t *testing.T) {
	t.Parallel()
	asked := 0
	tags := testTags()
	list := tags.List
	tags.List = func(ctx context.Context, repository string) (map[string]string, error) {
		asked++
		return list(ctx, repository)
	}
	for _, name := range []string{"actions/cache", "Actions/Cache"} {
		if pin, err := tags.find(t.Context(), name, "v4"); err != nil || pin != (Pin{four, "v4.2.2"}) {
			t.Errorf("find = %+v, %v", pin, err)
		}
	}
	if asked != 1 {
		t.Errorf("asked %d times", asked)
	}
	for i := range maxActions {
		_, _ = tags.find(t.Context(), "acme/"+strings.Repeat("a", i+1), "v4")
	}
	if _, err := tags.find(t.Context(), "acme/one-more", "v4"); err == nil || asked != maxActions {
		t.Errorf("asked %d times, %v", asked, err)
	}
}

func TestOnlyWorkflowsAreRead(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]bool{
		".github/workflows/ci.yml": true, ".github/workflows/my checks.yaml": true, ".github/workflows/.yml": false,
		".github/workflows/../../x.yml": false, ".github/workflows/..yml": true, ".github/workflows/a/b.yml": false, "/.github/workflows/ci.yml": false,
		".github/workflows/ci.yml\n": false, ".github/workflows/a\\b.yml": false, ".github/dependabot.yml": false, "action.yml": false,
		".github/actions/x/action.yml": false, ".GitHub/workflows/ci.yml": false, "x/.github/workflows/ci.yml": false, "": false,
	} {
		if got := IsFile(name); got != want {
			t.Errorf("IsFile(%q) = %v", name, got)
		}
	}

	dir, outside := t.TempDir(), t.TempDir()
	const name = ".github/workflows/ci.yml"
	gittest.Write(t, dir, name, "on: push\n")
	if err := Write(dir, name, []byte("on: pull_request\n")); err != nil {
		t.Fatal(err)
	}
	if text, err := Read(dir, name); err != nil || string(text) != "on: pull_request\n" {
		t.Errorf("Read = %q, %v", text, err)
	}
	gittest.Write(t, outside, "workflows/ci.yml", "outside\n")
	for link, target := range map[string]string{
		".github":                    outside,
		".github/workflows":          filepath.Join(outside, "workflows"),
		".github/workflows/ci.yml":   filepath.Join(outside, "workflows/ci.yml"),
		".github/workflows/none.yml": "",
		".github/workflows/dir.yml/": "",
	} {
		dir := t.TempDir()
		path := filepath.Join(dir, link)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if target != "" {
			if err := os.Symlink(target, path); err != nil {
				t.Skip(err)
			}
		}
		file := name
		if target == "" {
			file = strings.TrimSuffix(link, "/")
		}
		if text, err := Read(dir, file); err == nil {
			t.Errorf("%s: read %q", link, text)
		}
		if err := Write(dir, file, nil); err == nil {
			t.Errorf("%s: written", link)
		}
	}
	if text, err := os.ReadFile(filepath.Join(outside, "workflows/ci.yml")); err != nil || string(text) != "outside\n" {
		t.Errorf("the file outside has %q, %v", text, err)
	}
}

// Whatever a project writes, a repair changes only the lines that it says, and
// never ends the program.
func FuzzFix(f *testing.F) {
	for _, text := range []string{
		"name: CI\non: [push]\n\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: actions/checkout@v4\n      - run: |\n          make\n",
		"on: push\npermissions: write-all\njobs:\n  a:\n    steps:\n    - with:\n        x: 1\n      uses: 'actions/checkout@v4' # v4\n  b:\n    uses: a/b/c.yml@v5\n",
	} {
		for line := range 9 {
			f.Add(text, line+1)
		}
	}
	f.Fuzz(func(t *testing.T, text string, line int) {
		got, err := Fix(context.Background(), []byte(text), []Problem{{Unpinned, line}, {Credentials, line}, {Permissions, line}}, testTags())
		if err != nil {
			return
		}
		rest := strings.Split(string(got.Content), "\n")
		missing := 0
		for before := range strings.SplitSeq(text, "\n") {
			index := -1
			for i, after := range rest {
				if after == before {
					index = i
					break
				}
			}
			if index < 0 {
				missing++
				continue
			}
			rest = rest[index+1:]
		}
		if missing > 2 {
			t.Errorf("%d lines are gone:\n%s\nafter:\n%s", missing, text, got.Content)
		}
	})
}

func TestAnActionThatDoesNotAnswerIsAskedOnce(t *testing.T) {
	t.Parallel()
	asked := 0
	tags := &Tags{List: func(context.Context, string) (map[string]string, error) {
		asked++
		return nil, errors.New("no answer")
	}}
	for range 3 {
		if _, err := tags.find(t.Context(), "acme/gone", "v1"); err == nil || err.Error() != "no answer" {
			t.Errorf("error = %v", err)
		}
	}
	if asked != 1 {
		t.Errorf("asked %d times", asked)
	}
}

// The run and the publisher have to choose the same name.
func TestEqualVersionsHaveOneName(t *testing.T) {
	t.Parallel()
	commit := strings.Repeat("a", 40)
	references := map[string]string{"refs/tags/v4": commit, "refs/tags/v4.2.2": commit, "refs/tags/v4.02.2": commit, "refs/tags/v4.2.02": commit}
	for range 50 {
		if got := exact(references, "v4", commit); got != "v4.2.2" {
			t.Fatalf("exact = %s", got)
		}
	}
}
