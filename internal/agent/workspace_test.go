package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/llm"
	"github.com/yezz123/mendwire/internal/triage"
)

const token = "ghp_0123456789abcdefghij" // made up, so gitleaks:allow

func space(t *testing.T, edit bool) (*workspace, string) {
	t.Helper()
	parent := t.TempDir()
	dir := filepath.Join(parent, "project")
	for name, text := range map[string]string{
		"../outside.txt":           "outside",
		"app.py":                   "import yaml\nyaml.load(data)\nyaml.load(data)\nTOKEN = \"" + token + "\"\n",
		"src/deep/b.py":            "YAML.Load(x)\r\n" + strings.Repeat("x", 5000) + "\n",
		"node_modules/a/index.js":  "yaml.load(",
		"services/vendor/pay.ts":   "charge()\n",
		"package-lock.json":        `{"yaml.load(": 1}`,
		"package.json":             "{}",
		".env":                     "PASSWORD=hunter2",
		".env.example":             "PASSWORD=",
		"keys/Server.PEM":          "key",
		"keys/id_rsa":              "hunter2",
		"keys/old.txt":             "a\n-----BEGIN PRIVATE KEY-----\nabc\ndef\n-----END PRIVATE KEY-----\nb\n",
		"picture.png":              "\x89PNG\x00\x00yaml.load(",
		".git/hooks/sample":        "yaml.load(",
		".github/workflows/ci.yml": "on: push",
		"long.txt":                 strings.Repeat("line\n", 1000),
		"web/shop.js":              "first = items[0]\n\nsum += $total\nif (a || b) {\n",
	} {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{"out": "../outside.txt", "hooks": ".git/hooks", "settings.txt": ".env"} {
		if err := os.Symlink(target, filepath.Join(dir, link)); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	return &workspace{root: root, edit: edit}, dir
}

func use(w *workspace, tool string, input map[string]any) string {
	arguments, _ := json.Marshal(input)
	return w.do(llm.Call{Name: tool, Arguments: string(arguments)})
}

type in = map[string]any

func TestWorkspaceShowsTheProject(t *testing.T) {
	t.Parallel()
	w, dir := space(t, false)
	for _, tt := range []struct {
		tool  string
		input in
		want  string
	}{
		{listTool, in{"files": "*.py"}, "app.py\nsrc/deep/b.py"},
		{listTool, in{"files": "./src/**"}, "src/deep/b.py"},
		{listTool, in{"files": "/src/"}, "src/deep/b.py"},
		{listTool, in{"files": "src//deep/../**/*.py"}, "src/deep/b.py"},
		{listTool, in{"files": "*.ts"}, "services/vendor/pay.ts"},
		{searchTool, in{"text": "yaml.load("}, "app.py:2: yaml.load(data)\napp.py:3: yaml.load(data)\nsrc/deep/b.py:1: YAML.Load(x)"},
		{searchTool, in{"text": `load\(d`, "files": "app.py"}, "app.py:2: yaml.load(data)\napp.py:3: yaml.load(data)"},
		{searchTool, in{"text": "yaml.load(", "files": "package-lock.json"}, `package-lock.json:1: {"yaml.load(": 1}`},
		{searchTool, in{"text": "unsafe_load"}, "nothing found"},
		{searchTool, in{"text": "Yaml.load(data)"}, "app.py:2: yaml.load(data)\napp.py:3: yaml.load(data)"},
		{searchTool, in{"text": "items[0]"}, "web/shop.js:1: first = items[0]"},
		{searchTool, in{"text": "$total\n"}, "web/shop.js:3: sum += $total"},
		{searchTool, in{"text": "(a || b)"}, "web/shop.js:4: if (a || b) {"},
		{searchTool, in{"text": `ITEMS\[\d|= \$T`}, "web/shop.js:1: first = items[0]\nweb/shop.js:3: sum += $total"},
		{searchTool, in{"text": "(b || c)"}, `error: no line contains "(b || c)", and as an expression it matches even an empty line; search for something more specific`},
		{searchTool, in{"text": "import yaml\nyaml.load(data)"}, "error: text has several lines; search for one of them"},
		{readTool, in{"path": "app.py", "from": 2}, "2\tyaml.load(data)\n3\tyaml.load(data)\n4\tTOKEN = \"[removed]\"\n[lines 2 to 4 of 4]"},
		{readTool, in{"path": ".env.example"}, "1\tPASSWORD=\n"},
		{readTool, in{"path": "keys/old.txt", "from": 5}, "5\t\n6\tb\n[lines 5 to 6 of 6]"},
	} {
		if got := use(w, tt.tool, tt.input); got != tt.want {
			t.Errorf("%s %v:\n%s\nwant:\n%s", tt.tool, tt.input, got, tt.want)
		}
	}
	if got := use(w, readTool, in{"path": "long.txt"}); !strings.HasSuffix(got, "[lines 1 to 400 of 1000]") {
		t.Errorf("a long file ends with %q", got[len(got)-40:])
	}
	if got := use(w, searchTool, in{"text": "line"}); !strings.HasSuffix(got, "[100 of 1000 lines in 1 files; search for something more specific, or in fewer files]") {
		t.Errorf("many lines end with %q", got[len(got)-90:])
	}
	if got := use(w, readTool, in{"path": "src/deep/b.py"}); len(got) > 600 {
		t.Errorf("a long line is not cut: %d characters", len(got))
	}
	names := filepath.Join(dir, strings.Repeat("a", 200), strings.Repeat("b", 200))
	if err := os.MkdirAll(names, 0o750); err != nil {
		t.Fatal(err)
	}
	for i := range 100 {
		if err := os.WriteFile(filepath.Join(names, strconv.Itoa(i)+".rb"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if got := use(w, listTool, in{"files": "*.rb"}); len(got) > maxOutput+1000 || !strings.HasSuffix(got, " of 100 files; ask for fewer with files]") {
		t.Errorf("long names: %d characters, which end with %q", len(got), got[len(got)-50:])
	}
}

// A model would take "nothing found" for an answer, so it has to hear when it
// looked nowhere.
func TestWorkspaceReadsOnlySomeLines(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("a\nb\nc\nd\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	space := &workspace{root: root}
	for _, tt := range []struct {
		from, to int
		want     string
	}{
		{0, 0, "1\ta\n2\tb\n3\tc\n4\td\n"},
		{2, 3, "2\tb\n3\tc\n[lines 2 to 3 of 4]"},
		{0, 1, "1\ta\n[lines 1 to 1 of 4]"},
		{3, 99, "3\tc\n4\td\n[lines 3 to 4 of 4]"},
		{3, 2, ""},
		{2, -1, ""},
	} {
		if text, err := space.read("a.txt", tt.from, tt.to); text != tt.want || (err == nil) != (tt.want != "") {
			t.Errorf("%d to %d: %q, %v", tt.from, tt.to, text, err)
		}
	}
	if got := space.do(llm.Call{Name: readTool, Arguments: `{"path":"a.txt","to":1}`}); got != "1\ta\n[lines 1 to 1 of 4]" {
		t.Errorf("the tool ignores to: %q", got)
	}
}

func TestWorkspaceSaysWhenNoFileWasSearched(t *testing.T) {
	t.Parallel()
	w, _ := space(t, false)
	for _, everything := range []string{".", "/", "./", " ", "**", "*"} {
		if got, want := use(w, listTool, in{"files": everything}), use(w, listTool, nil); got != want {
			t.Errorf("%q does not name all files, but:\n%s", everything, got)
		}
	}
	for files, want := range map[string]string{
		"*.{py,js}": "no file matches", "*.py,*.js": "no file matches", "*.rb": "no file matches", "../outside.txt": "no file matches",
		".env": "may hold keys are left out", "node_modules/**": "installed packages", "*-lock.json": "package-lock.json is only searched", "*.png": "picture.png is not a text",
	} {
		if got := use(w, searchTool, in{"text": "load", "files": files}); !strings.HasPrefix(got, failed) || !strings.Contains(got, want) {
			t.Errorf("a search in %q: %s, want %q", files, got, want)
		}
	}
	if got := use(w, searchTool, in{"text": "unsafe_load", "files": "*.py"}); got != "nothing found" {
		t.Errorf("a search that finds nothing: %s", got)
	}
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	empty := &workspace{root: root}
	if list, found := use(empty, listTool, nil), use(empty, searchTool, in{"text": "a"}); list != "no files" || found != "nothing found" {
		t.Errorf("an empty project: %s, %s", list, found)
	}
}

// A working folder can hold the files of a database that only its server may
// read.
func TestWorkspaceSkipsAClosedFolder(t *testing.T) {
	t.Parallel()
	w, dir := space(t, false)
	closed := filepath.Join(dir, "data", "db")
	if err := os.MkdirAll(closed, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(closed, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(closed, 0o700) }) // so that it can be deleted
	if got := use(w, listTool, in{"files": "*.py"}); got != "app.py\nsrc/deep/b.py" {
		t.Errorf("a list: %s", got)
	}
	if got := use(w, searchTool, in{"text": "import yaml"}); got != "app.py:1: import yaml" {
		t.Errorf("a search: %s", got)
	}
	if err := os.Chmod(dir, 0); err != nil {
		t.Fatal(err)
	}
	got := use(w, listTool, nil)
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if os.Getuid() != 0 && !strings.Contains(got, "permission denied") {
		t.Errorf("a list of a project that cannot be read: %s", got)
	}
}

// Whatever a model asks for, it sees no secrets and nothing outside.
func TestWorkspaceKeepsSecrets(t *testing.T) {
	t.Parallel()
	w, dir := space(t, true)
	for path, want := range map[string]string{
		"../outside.txt": "not a file of the project", "/etc/passwd": "not a file of the project", dir + "/app.py": "not a file of the project",
		"": "not a file of the project", "out": "is a link", "settings.txt": "is a link", "hooks/sample": "is a link",
		".env": "stays closed", "src/../.ENV": "stays closed", "keys/Server.PEM": "stays closed", ".git/hooks/sample": "stays closed", ".GIT/config": "stays closed",
		"src": "is a folder", "picture.png": "not a text", "no.py": "there is no file",
		// macOS and Windows would open these under another name.
		"App.py": "there is no file", "SRC/deep/b.py": "there is no file", "keys/id_r\u017fa": "there is no file",
	} {
		for tool, input := range map[string]in{
			readTool: {"path": path}, editTool: {"path": path, "old": "e", "new": "b"},
		} {
			if got := use(w, tool, input); !strings.HasPrefix(got, "error: ") || !strings.Contains(got, want) {
				t.Errorf("%s %q: %s, want %q", tool, path, got, want)
			}
		}
	}
	everything := use(w, listTool, nil) + use(w, searchTool, in{"text": "."})
	for _, secret := range []string{token, "hunter2", "abc", ".env\n", "Server.PEM", ".git/", "node_modules", "outside"} {
		if strings.Contains(everything, secret) {
			t.Errorf("the model sees %q", secret)
		}
	}
}

func TestWorkspaceChangesOnlyTheProjectsCode(t *testing.T) {
	t.Parallel()
	w, dir := space(t, true)
	read := func(name string) string {
		data, _ := os.ReadFile(filepath.Join(dir, name))
		return string(data)
	}
	if err := os.WriteFile(filepath.Join(dir, "data.csv"), make([]byte, triage.MaxFile+1), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		tool  string
		input in
		want  string
	}{
		{editTool, in{"path": "app.py", "old": "yaml.load(data)", "new": "x"}, "2 times"},
		{editTool, in{"path": "app.py", "old": "yaml.dump", "new": "x"}, "does not contain"},
		{editTool, in{"path": "app.py", "old": "", "new": "x"}, "old is empty"},
		{editTool, in{"path": "app.py", "old": "import", "new": "import"}, "the same"},
		{editTool, in{"path": "package-lock.json", "old": "1", "new": "2"}, "made by a program"},
		{writeTool, in{"path": "app.py", "content": "TOKEN = \"[removed]\""}, "would delete the key"},
		{writeTool, in{"path": ".github/workflows/ci.yml", "content": "x"}, "is protected"},
		{writeTool, in{"path": ".cursor/rules/a.md", "content": "x"}, "is protected"},
		{writeTool, in{"path": "sub/AGENTS.md", "content": "x"}, "is protected"},
		{writeTool, in{"path": "hooks/pre-commit", "content": "x"}, "is a link"},
		{writeTool, in{"path": ".git/hooks/pre-commit", "content": "x"}, "stays closed"},
		{writeTool, in{"path": "../new.txt", "content": "x"}, "not a file of the project"},
		{writeTool, in{"path": "app.py/x", "content": "x"}, "cannot be"},
		{writeTool, in{"path": "picture.png", "content": "x"}, "picture.png is not a text"},
		{writeTool, in{"path": "data.csv", "content": "x"}, "data.csv is too large"},
		{writeTool, in{"path": "src", "content": "x"}, "src is a folder"},
		{"run_command", in{"command": "id"}, "there is no tool"},
	} {
		if got := use(w, tt.tool, tt.input); !strings.HasPrefix(got, "error: ") || !strings.Contains(got, tt.want) {
			t.Errorf("%s %v: %s, want %q", tt.tool, tt.input, got, tt.want)
		}
	}
	if got := w.do(llm.Call{Name: readTool, Arguments: "app.py"}); !strings.Contains(got, "not the expected JSON") {
		t.Errorf("broken arguments: %s", got)
	}
	if got := use(w, editTool, in{"path": "app.py", "old": "import yaml\nyaml.load(data)", "new": "import yaml\nyaml.safe_load(data)"}); got != "saved app.py" {
		t.Error(got)
	}
	if got := read("app.py"); got != "import yaml\nyaml.safe_load(data)\nyaml.load(data)\nTOKEN = \""+token+"\"\n" {
		t.Errorf("app.py = %q", got)
	}
	if got := use(w, writeTool, in{"path": "tests/new/test_a.py", "content": "ok\n"}); got != "saved tests/new/test_a.py" || read("tests/new/test_a.py") != "ok\n" {
		t.Error(got)
	}
	reader, _ := space(t, false)
	if got := use(reader, writeTool, in{"path": "a.txt", "content": "x"}); !strings.Contains(got, "there is no tool") || strings.Contains(names(reader.tools()), "write") {
		t.Errorf("a reader may write: %s", got)
	}
}

// read_file does not show how a line ends, so a model cannot copy it.
func TestWorkspaceKeepsLineEnds(t *testing.T) {
	t.Parallel()
	const windows = "first()\r\nsecond()\r\nthird()\r\n"
	w, dir := space(t, true)
	for i, tt := range []struct {
		before, tool string
		input        in
		after        string
	}{
		{windows, editTool, in{"old": "first()\nsecond()", "new": "first()\nnew()\nsecond()"}, "first()\r\nnew()\r\nsecond()\r\nthird()\r\n"},
		{windows, editTool, in{"old": "third()", "new": "third()\nfourth()"}, windows + "fourth()\r\n"},
		{windows, editTool, in{"old": "\nsecond()\n", "new": "\n"}, "first()\r\nthird()\r\n"},
		{windows, editTool, in{"old": "second()\r\nthird()\r\n", "new": "\r\n"}, "first()\r\n\r\n"},
		{windows, writeTool, in{"content": "first()\nlast()\n"}, "first()\r\nlast()\r\n"},
		{"a\nb\n", editTool, in{"old": "a\r\nb", "new": "a\r\nc"}, "a\nc\n"},
		{"a\nb\n", writeTool, in{"content": "a\r\nc\r\n"}, "a\nc\n"},
		{"", writeTool, in{"content": "a\r\nc\r\n"}, "a\r\nc\r\n"},
		{"a\r\nb\nc\nd\n", editTool, in{"old": "a\nb\nc", "new": "a\nc"}, "a\nc\nd\n"},
		{"a\r\nb\nc\nd\n", editTool, in{"old": "d", "new": "e"}, "a\r\nb\nc\ne\n"},
	} {
		name := "ends" + strconv.Itoa(i) + ".py"
		if err := os.WriteFile(filepath.Join(dir, name), []byte(tt.before), 0o600); err != nil {
			t.Fatal(err)
		}
		tt.input["path"] = name
		said := use(w, tt.tool, tt.input)
		if data, err := os.ReadFile(filepath.Join(dir, name)); err != nil || string(data) != tt.after {
			t.Errorf("%s %q in %q: %s\n%q, want\n%q, %v", tt.tool, tt.input, tt.before, said, data, tt.after, err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "twice.py"), []byte("a\r\nb\r\na\nb\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := use(w, editTool, in{"path": "twice.py", "old": "a\nb", "new": "c"}); !strings.Contains(got, "2 times") {
		t.Errorf("a text that is there twice: %s", got)
	}
}
