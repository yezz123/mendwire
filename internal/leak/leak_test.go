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
			got, err := Replace(tt.file, []byte(before), []Change{{place, "KEY"}})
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
		"another language":       {"a.yml", "key: \"SECRET\"\n", "can only do this in"},
		"no string":              {"a.py", "# old key: SECRET\n", "not in a string"},
		"a comment":              {"a.js", "x() // was \"SECRET\"\n", "not in a string"},
		"a longer comment":       {"a.java", "/*\n key = \"SECRET\"\n*/\n", "not in a string"},
		"a longer text":          {"a.py", "HELP = \"\"\"\nkey = \"SECRET\"\n\"\"\"\n", "not in a string"},
		"a template":             {"a.js", "const s = `\nkey = \"SECRET\"\n`\n", "not in a string"},
		"a template with code":   {"a.js", "const s = `SECRET${x}`\n", "more in it"},
		"escapes":                {"a.js", "const s = \"SECRET\\n\"\n", "more in it"},
		"a tag":                  {"a.js", "const s = sql`SECRET`\n", "not a simple value"},
		"a name of a value":      {"a.js", "x = {\"SECRET\": 1}\n", "not a simple value"},
		"an attribute":           {"a.jsx", "a = <Pay\n  apiKey=\"SECRET\"\n/>\n", "not a simple value"},
		"the text of a page":     {"a.jsx", "a = <p>key: \"SECRET\"</p>\n", "not a simple value"},
		"a type":                 {"a.ts", "export type Key = \"SECRET\"\n", "part of a type"},
		"bytes":                  {"a.py", "KEY = b\"SECRET\"\n", "not a simple value"},
		"two strings in a row":   {"a.py", "KEY = (\"SECRET\"\n       \"more\")\n", "not a simple value"},
		"the second in a row":    {"a.py", "KEY = (\"more\"\n       \"SECRET\")\n", "not a simple value"},
		"a pattern":              {"a.py", "match x:\n    case \"SECRET\":\n        pass\n", "not a simple value"},
		"an annotation":          {"A.java", "class A {\n  @Value(\"SECRET\") String key;\n}\n", "annotation"},
		"a text over lines":      {"a.rb", "x = <<~SQL\n  key = \"SECRET\"\nSQL\n", "longer text"},
		"code in a text":         {"a.rb", "x = \"SECRET#{y}\"\n", "more in it"},
		"a constant of Go":       {"a.go", "package a\n\nconst key = \"SECRET\"\n", "constant"},
		"a case of Go":           {"a.go", "package a\n\nfunc f(x string) {\n\tswitch x {\n\tcase \"SECRET\":\n\t}\n}\n", "constant"},
		"a tag of Go":            {"a.go", "package a\n\ntype a struct {\n\tb int `SECRET`\n}\n", "import or a type"},
		"a name of a value (Go)": {"a.go", "package a\n\nvar a = map[string]int{\"SECRET\": 1}\n", "name of a value"},
		"broken Go":              {"a.go", "package a\n\nvar key = \"SECRET\n", "not valid Go"},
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
			got, err := Replace(tt.file, text, []Change{{Place{line, start}, "KEY"}})
			if err == nil || !strings.Contains(err.Error(), tt.reason) || strings.Contains(err.Error(), secret) {
				t.Errorf("got %q, %v", got, err)
			}
		})
	}
}

// Two places in one file, and one that is no string any more.
func TestSeveralPlaces(t *testing.T) {
	t.Parallel()
	text := []byte("a = \"first-secret\"\nb, c = \"second-secret\", \"third-secret\"\n")
	got, err := Replace("a.py", text, []Change{{Place{1, 5}, "A"}, {Place{2, 25}, "C"}, {Place{2, 8}, "B"}})
	want := "import os\n\na = os.environ[\"A\"]\nb, c = os.environ[\"B\"], os.environ[\"C\"]\n"
	if err != nil || string(got) != want {
		t.Errorf("got %v:\n%s", err, got)
	}
	for _, changes := range [][]Change{{{Place{1, 5}, "A"}, {Place{1, 5}, "B"}}, {{Place{1, 6}, "A"}}, {{Place{9, 1}, "A"}}, {{Place{-1, 1}, "A"}}, {{Place{1, -9}, "A"}}} {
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
		"const a = \"%s\"\n", "a = `x${f(\"%s\")}`", "x = {\"a\": '%s'}\r\n", "\"\"\"a\"\"\"\nfrom __future__ import (a,\nb)\nk = '%s'",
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
		got, err := Replace(file, []byte(text), []Change{{place, "KEY"}})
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
