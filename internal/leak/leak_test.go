package leak

import (
	"bytes"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unicode/utf8"
)

// secret looks like one, but no scanner knows its form.
const secret = "Zx81-not-a-real-secret"

// find looks for the string with the secret, as a scanner would name it.
func find(file, text string) (Place, error) {
	index := strings.Index(text, secret)
	line := strings.Count(text[:index], "\n") + 1
	from := index - strings.LastIndex(text[:index], "\n")
	return Find(file, []byte(text), line, from, from+len(secret)-1)
}

func TestASecretBecomesAVariable(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct{ file, before, after string }{
		"a constant of JavaScript": {"a.js", "const key = 'SECRET';\n", "const key = process.env.KEY;\n"},
		"one of several strings":   {"a.mjs", "const pay = require(\"stripe\")(\"SECRET\");\n", "const pay = require(\"stripe\")(process.env.KEY);\n"},
		"a value of an object":     {"a.ts", "export default {\n  'api-key': `SECRET`, name: \"x\"\n}\n", "export default {\n  'api-key': process.env.KEY, name: \"x\"\n}\n"},
		"a part of an address":     {"a.js", "connect(\"postgres://shop:SECRET@db/shop\")\n", "connect(process.env.KEY)\n"},
		"a default":                {"a.ts", "const key = given ?? \"SECRET\"\n", "const key = given ?? process.env.KEY\n"},
		"in a template":            {"a.js", "x(`a ${f(\"SECRET\")} b`)\n", "x(`a ${f(process.env.KEY)} b`)\n"},
		"behind a pattern":         {"a.js", "const p = /[\"'/]/g, key = \"SECRET\"\n", "const p = /[\"'/]/g, key = process.env.KEY\n"},
		"below the text of JSX":    {"a.jsx", "const a = <p>Don't</p>\nconst key = \"SECRET\"\n", "const a = <p>Don't</p>\nconst key = process.env.KEY\n"},
		"over two lines":           {"a.ts", "const type = 1\nconst key =\n  \"SECRET\"\npay(\n  \"x\")\n", "const type = 1\nconst key =\n  process.env.KEY\npay(\n  \"x\")\n"},
		"behind a tag":             {"a.jsx", "const a = <Pay kind={x} on />;\nlet b, key = \"SECRET\"\n", "const a = <Pay kind={x} on />;\nlet b, key = process.env.KEY\n"},
		"behind a division":        {"a.js", "const a = (b) / 2, key = \"SECRET\", c = d / 2\n", "const a = (b) / 2, key = process.env.KEY, c = d / 2\n"},
		"with uses of process":     {"a.js", "import process from 'node:process'\nif (typeof process !== 'undefined') process.exit(x.process, { process: 1 })\nconst key = \"SECRET\"\n", "import process from 'node:process'\nif (typeof process !== 'undefined') process.exit(x.process, { process: 1 })\nconst key = process.env.KEY\n"},
		"with a method process":    {"a.jsx", "class A { process(x) { return <p>We process your order</p> } }\nconst key = \"SECRET\"\n", "class A { process(x) { return <p>We process your order</p> } }\nconst key = process.env.KEY\n"},
		"with uses of System":      {"A.java", "class A {\n  String k = f(System::getenv, \"SECRET\");\n}\n", "class A {\n  String k = f(System::getenv, System.getenv(\"KEY\"));\n}\n"},
		"with uses of ENV":         {"a.rb", "x = Settings.new(ENV) if ENV == y\nkey = \"SECRET\"\n", "x = Settings.new(ENV) if ENV == y\nkey = ENV.fetch(\"KEY\")\n"},
		"with a field os":          {"a.go", "package a\n\ntype a struct{ os, key string }\n\nvar b = a{os: \"x\", key: \"SECRET\"}\n", "package a\n\nimport \"os\"\n\ntype a struct{ os, key string }\n\nvar b = a{os: \"x\", key: os.Getenv(\"KEY\")}\n"},
		"an arrow":                 {"a.js", "const key = () => \"SECRET\"\n", "const key = () => process.env.KEY\n"},
		"Python":                   {"a.py", "KEY = \"SECRET\"\n", "import os\n\nKEY = os.environ[\"KEY\"]\n"},
		"Python with an import":    {"a.py", "import sys, os.path  # x\nKEY = 'SECRET'\n", "import sys, os.path  # x\nKEY = os.environ[\"KEY\"]\n"},
		"Python with another os":   {"a.py", "import os as system\nKEY = 'SECRET'\n", "import os\nimport os as system\nKEY = os.environ[\"KEY\"]\n"},
		"Python with a text above": {
			"a.py", "#!/usr/bin/env python\n\"\"\"Settings.\n\nimport os\n\"\"\"\nfrom __future__ import (\n    annotations,\n)\n\nimport sys\n\nconnect(user=\"a\", key=\"SECRET\")\n",
			"#!/usr/bin/env python\n\"\"\"Settings.\n\nimport os\n\"\"\"\nfrom __future__ import (\n    annotations,\n)\n\nimport os\nimport sys\n\nconnect(user=\"a\", key=os.environ[\"KEY\"])\n",
		},
		"the lines of Windows": {"a.py", "\"\"\"x\"\"\"\r\nd = {\"key\": \"SECRET\"}\r\n", "\"\"\"x\"\"\"\r\nimport os\r\n\r\nd = {\"key\": os.environ[\"KEY\"]}\r\n"},
		"Go":                   {"a.go", "package a\n\nvar key = \"SECRET\"\n", "package a\n\nimport \"os\"\n\nvar key = os.Getenv(\"KEY\")\n"},
		"Go with imports": {
			"a.go", "package a\n\nimport (\n\t\"fmt\"\n\t\"strings\"\n)\n\nfunc f() { fmt.Println(strings.ToUpper(`SECRET`)) }\n",
			"package a\n\nimport (\n\t\"fmt\"\n\t\"os\"\n\t\"strings\"\n)\n\nfunc f() { fmt.Println(strings.ToUpper(os.Getenv(\"KEY\"))) }\n",
		},
		"Go with one import":     {"a.go", "package a\n\nimport \"fmt\"\n\nvar key = fmt.Sprint(\"SECRET\")\n", "package a\n\nimport \"fmt\"\nimport \"os\"\n\nvar key = fmt.Sprint(os.Getenv(\"KEY\"))\n"},
		"Go with a name for it":  {"a.go", "package a\n\nimport sys \"os\"\n\nvar key, _ = \"SECRET\", sys.Args\n", "package a\n\nimport sys \"os\"\n\nvar key, _ = sys.Getenv(\"KEY\"), sys.Args\n"},
		"Go that nobody formats": {"a.go", "package a\nimport \"os\"\nvar  key = \"SECRET\"\nvar _ = os.Args\n", "package a\nimport \"os\"\nvar  key = os.Getenv(\"KEY\")\nvar _ = os.Args\n"},
		"Java":                   {"A.java", "class A {\n  static final String KEY = \"SECRET\"; // x\n}\n", "class A {\n  static final String KEY = System.getenv(\"KEY\"); // x\n}\n"},
		"Ruby":                   {"a.rb", "Pay.setup(:key => 'SECRET', name: \"a\")\n", "Pay.setup(:key => ENV.fetch(\"KEY\"), name: \"a\")\n"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			before, after := strings.ReplaceAll(tt.before, "SECRET", secret), tt.after
			place, err := find(tt.file, before)
			if err != nil {
				t.Fatal(err)
			}
			if text, err := Text(tt.file, []byte(before), place); err != nil || !strings.Contains(text, secret) {
				t.Errorf("the text is %q, %v", text, err)
			}
			got, err := Replace(tt.file, []byte(before), []Change{{Place: place, Variable: "KEY"}})
			if err != nil || string(got) != after {
				t.Errorf("got %v:\n%s\nwant:\n%s", err, got, after)
			}
		})
	}
}

// All of these would break the code, or change what a person did not mean.
func TestWhatIsNotAValueStays(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct{ file, text, reason string }{
		"another language":         {"a.yml", "key: \"SECRET\"\n", "can only do this in"},
		"no string":                {"a.py", "# old key: SECRET\n", "not in a string"},
		"a comment":                {"a.js", "x() // was \"SECRET\"\n", "not in a string"},
		"a longer comment":         {"a.java", "/*\n key = \"SECRET\"\n*/\n", "not in a string"},
		"a longer text":            {"a.py", "HELP = \"\"\"\nkey = \"SECRET\"\n\"\"\"\n", "not in a string"},
		"a template":               {"a.js", "const s = `\nkey = \"SECRET\"\n`\n", "not in a string"},
		"a template with code":     {"a.js", "const s = `SECRET${x}`\n", "more in it"},
		"escapes":                  {"a.js", "const s = \"SECRET\\n\"\n", "more in it"},
		"a tag":                    {"a.js", "const s = sql`SECRET`\n", "not a simple value"},
		"a name of a value":        {"a.js", "x = {\"SECRET\": 1}\n", "not a simple value"},
		"an attribute":             {"a.jsx", "a = <Pay\n  apiKey=\"SECRET\"\n/>\n", "not a simple value"},
		"the text of a page":       {"a.jsx", "a = <p>key: \"SECRET\"</p>\n", "not a simple value"},
		"an attribute with spaces": {"a.jsx", "a = <Pay kind={{a: 1}} on-x=\"y\" token = \"SECRET\"\n/>\n", "not a simple value"},
		"a pattern behind if":      {"a.js", "if (ok(1)) /(\"SECRET\")/.test(s)\n", "more in it"},
		"a type over two lines":    {"a.ts", "type Token =\n  \"SECRET\";\n", "part of a type"},
		"one of several types":     {"a.ts", "type Token =\n  | \"a\"\n  | \"SECRET\"\n", "part of a type"},
		"an annotation over lines": {"A.java", "class A {\n  @Value(\n    \"SECRET\")\n  String key;\n}\n", "annotation"},
		"a type":                   {"a.ts", "export type Key = \"SECRET\"\n", "part of a type"},
		"bytes":                    {"a.py", "KEY = b\"SECRET\"\n", "not a simple value"},
		"two strings in a row":     {"a.py", "KEY = (\"SECRET\"\n       \"more\")\n", "not a simple value"},
		"the second in a row":      {"a.py", "KEY = (\"more\"\n       \"SECRET\")\n", "not a simple value"},
		"a pattern":                {"a.py", "match x:\n    case \"SECRET\":\n        pass\n", "not a simple value"},
		"an annotation":            {"A.java", "class A {\n  @Value(\"SECRET\") String key;\n}\n", "annotation"},
		"a text over lines":        {"a.rb", "x = <<~SQL\n  key = \"SECRET\"\nSQL\n", "longer text"},
		"code in a text":           {"a.rb", "x = \"SECRET#{y}\"\n", "more in it"},
		"a constant of Go":         {"a.go", "package a\n\nconst key = \"SECRET\"\n", "constant"},
		"a case of Go":             {"a.go", "package a\n\nfunc f(x string) {\n\tswitch x {\n\tcase \"SECRET\":\n\t}\n}\n", "constant"},
		"a tag of Go":              {"a.go", "package a\n\ntype a struct {\n\tb int `SECRET`\n}\n", "import or a type"},
		"a name of a value (Go)":   {"a.go", "package a\n\nvar a = map[string]int{\"SECRET\": 1}\n", "name of a value"},
		"broken Go":                {"a.go", "package a\n\nvar key = \"SECRET\n", "not valid Go"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := find(tt.file, strings.ReplaceAll(tt.text, "SECRET", secret))
			if err == nil || !strings.Contains(err.Error(), tt.reason) || strings.Contains(err.Error(), secret) {
				t.Errorf("error = %v", err)
			}
		})
	}
}

func TestNothingOfTheSecretStays(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct{ file, text, reason string }{
		"in a comment":        {"a.js", "const key = \"SECRET\" // SECRET\n", "in the file again"},
		"as the variable":     {"a.go", "package a\n\nvar key = \"KEY\"\n", "in the file again"},
		"another os":          {"a.go", "package a\n\nvar key, os = \"SECRET\", 1\n", "something else"},
		"nowhere to put this": {"a.py", "\"\"\"x\"\"\"; KEY = \"SECRET\"\n", "no clear place"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			text := []byte(strings.ReplaceAll(tt.text, "SECRET", secret))
			line := bytes.Count(text[:bytes.LastIndexByte(text, '=')], []byte("\n")) + 1
			start := strings.Index(Line(text, line), "= \"") + 3
			got, err := Replace(tt.file, text, []Change{{Place: Place{line, start}, Variable: "KEY"}})
			if err == nil || !strings.Contains(err.Error(), tt.reason) || strings.Contains(err.Error(), secret) {
				t.Errorf("got %q, %v", got, err)
			}
		})
	}
}

// The name that reads the environment is something else in these files, or could be.
func TestAHiddenNameStopsTheChange(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct{ file, text string }{
		"a parameter of Go":         {"a.go", "package a\n\nfunc f(os string) string { return \"SECRET\" }\n"},
		"a type of Go":              {"a.go", "package a\n\ntype os struct{}\n\nvar key = \"SECRET\"\n"},
		"a function of Go":          {"a.go", "package a\n\nfunc os() string { return \"SECRET\" }\n"},
		"a variable of Go":          {"a.go", "package a\n\nimport \"os\"\n\nvar _ = os.Args\n\nfunc f() string {\n\tos := 1\n\t_ = os\n\treturn \"SECRET\"\n}\n"},
		"a loop of Go":              {"a.go", "package a\n\nimport sys \"os\"\n\nfunc f() (key string) {\n\tfor _, sys := range sys.Args {\n\t\t_, key = sys, \"SECRET\"\n\t}\n\treturn\n}\n"},
		"another package":           {"a.go", "package a\n\nimport os \"example.com/os\"\n\nvar key = os.Key(\"SECRET\")\n"},
		"a parameter of Python":     {"a.py", "def f(os):\n    return \"SECRET\"\n"},
		"another module":            {"a.py", "import system as os\nkey = \"SECRET\"\n"},
		"a part of a module":        {"a.py", "from system import os\nkey = \"SECRET\"\n"},
		"a variable of JavaScript":  {"a.js", "const process = start()\nconst key = \"SECRET\"\n"},
		"a function of JavaScript":  {"a.js", "function process() { return \"SECRET\" }\n"},
		"a parameter of JavaScript": {"a.js", "function f(a, process) { return \"SECRET\" }\n"},
		"a parameter of TypeScript": {"a.ts", "function f(process?: Job) { return \"SECRET\" }\n"},
		"a parameter of an arrow":   {"a.js", "const f = process => \"SECRET\"\n"},
		"a part of an object":       {"a.js", "const { process } = require('./jobs'), key = \"SECRET\"\n"},
		"a parameter of Java":       {"A.java", "class A {\n  String f(Object System) { return \"SECRET\"; }\n}\n"},
		"another class":             {"A.java", "import shop.System;\nclass A {\n  String key = \"SECRET\";\n}\n"},
		"a module of Ruby":          {"a.rb", "module ENV\n  KEY = \"SECRET\"\nend\n"},
		"a constant of Ruby":        {"a.rb", "ENV = {}\nkey = \"SECRET\"\n"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			text := strings.ReplaceAll(tt.text, "SECRET", secret)
			place, err := find(tt.file, text)
			if err != nil {
				t.Fatal(err)
			}
			got, err := Replace(tt.file, []byte(text), []Change{{Place: place, Variable: "KEY"}})
			if err == nil || !strings.Contains(err.Error(), "can mean something else in this file") {
				t.Errorf("got %v:\n%s", err, got)
			}
		})
	}
}

// The errors of other programs can be long. The publisher refuses such results, and
// would then do nothing for all other projects either.
func TestAReasonHasALimit(t *testing.T) {
	t.Parallel()
	entries := []Revoked{{}, {}}
	for _, reason := range []string{strings.Repeat("é", MaxReason), "x" + strings.Repeat("é", MaxReason)} {
		left := Leave(entries, reason)
		if len(left) != 2 || len(left[0].Reason) > MaxReason || len(left[0].Reason) < MaxReason-3 || !utf8.ValidString(left[0].Reason) || !strings.HasSuffix(left[0].Reason, "é…") {
			t.Errorf("the reason has %d bytes: %q", len(left[0].Reason), left[0].Reason)
		}
	}
	if left := Leave(entries, "short"); left[1].Reason != "short" {
		t.Errorf("reason = %q", left[1].Reason)
	}
}

// Two places in one file, and one that is no string any more.
func TestSeveralPlaces(t *testing.T) {
	t.Parallel()
	text := []byte("a = \"first-secret\"\nb, c = \"second-secret\", \"third-secret\"\n")
	got, err := Replace("a.py", text, []Change{{Place: Place{1, 5}, Variable: "A"}, {Place: Place{2, 25}, Variable: "C"}, {Place: Place{2, 8}, Variable: "B"}})
	want := "import os\n\na = os.environ[\"A\"]\nb, c = os.environ[\"B\"], os.environ[\"C\"]\n"
	if err != nil || string(got) != want {
		t.Errorf("got %v:\n%s", err, got)
	}
	for _, changes := range [][]Change{{{Place: Place{1, 5}, Variable: "A"}, {Place: Place{1, 5}, Variable: "B"}}, {{Place: Place{1, 6}, Variable: "A"}}, {{Place: Place{9, 1}, Variable: "A"}}, {{Place: Place{-1, 1}, Variable: "A"}}, {{Place: Place{1, -9}, Variable: "A"}}} {
		if got, err := Replace("a.py", text, changes); err == nil {
			t.Errorf("%v became %q", changes, got)
		}
	}
	if _, err := Find("a.py", text, 2, 1, 60); err == nil || !strings.Contains(err.Error(), "several strings") {
		t.Errorf("error = %v", err)
	}
}

func TestReadStaysInTheProject(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "a.js")
	for _, file := range []string{outside, filepath.Join(dir, "b.js")} {
		if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := Write(dir, "b.js", []byte("y")); err != nil {
		t.Error(err)
	}
	if got, err := Read(dir, "b.js"); err != nil || string(got) != "y" {
		t.Errorf("read %q, %v", got, err)
	}
	if err := Write(dir, "new.js", []byte("y")); err == nil {
		t.Error("a new file was made")
	}
	if runtime.GOOS == "windows" {
		return // links need more rights there
	}
	if err := os.Symlink(outside, filepath.Join(dir, "a.js")); err != nil {
		t.Fatal(err)
	}
	if err := Write(dir, "a.js", []byte("y")); err == nil {
		t.Error("a link was followed")
	}
}

// Whatever the code is, a change only touches the string, and no secret stays.
func FuzzReplace(f *testing.F) {
	for _, seed := range []string{
		"const a = \"%s\"\n", "a = `x${f(\"%s\")}`", "a = `x${(b)} ${(\"%s\")}`", "x = {\"a\": '%s'}\r\n", "\"\"\"a\"\"\"\nfrom __future__ import (a,\nb)\nk = '%s'",
		"package a\n\nvar k = \"%s\"\n", "package a\nimport (\n\t\"fmt\"\n)\nvar k = fmt.Sprint(`%s`)\n", "/[\"/]/ + '%s'", "a = <p>it's</p>, \"%s\"", "from __future__ import (", "`${`${",
	} {
		for file := range map[string]bool{"a.js": true, "a.py": true, "a.go": true, "a.java": true, "a.rb": true} {
			f.Add(file, strings.ReplaceAll(seed, "%s", secret))
		}
	}
	f.Fuzz(func(t *testing.T, file, text string) {
		found, err := literals(file, []byte(text))
		if err != nil {
			return
		}
		for _, l := range found {
			if l.start < 0 || l.end > len(text) || l.start >= l.end {
				t.Fatalf("a string from %d to %d", l.start, l.end)
			}
		}
		if !strings.Contains(text, secret) {
			return
		}
		place, err := find(file, text)
		if err != nil {
			return
		}
		got, err := Replace(file, []byte(text), []Change{{Place: place, Variable: "KEY"}})
		if err != nil {
			return
		}
		if bytes.Contains(got, []byte(secret)) {
			t.Fatalf("the secret is still in %q", got)
		}
		if languageOf(file) == golang {
			if _, err := parser.ParseFile(token.NewFileSet(), "", got, 0); err != nil {
				t.Fatalf("%q became %q: %v", text, got, err)
			}
			return
		}
		if languageOf(file) == python {
			return // it can have one more import
		}
		start, _ := bounds([]byte(text), place.Line)
		start += place.Column - 1
		inside, err := Text(file, []byte(text), place)
		if want := text[:start] + Expression(file, "KEY") + text[start+len(inside)+2:]; err != nil || string(got) != want {
			t.Fatalf("%q became %q, %v", text, got, err)
		}
	})
}
