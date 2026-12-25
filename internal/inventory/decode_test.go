package inventory

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"
	"github.com/goccy/go-yaml"
	"github.com/goccy/go-yaml/ast"
	yamlparser "github.com/goccy/go-yaml/parser"
)

// lines writes a line for each number from 1 on.
func lines(count int, line func(i int) string) string {
	var text strings.Builder
	for i := range count {
		text.WriteString(line(i+1) + "\n")
	}
	return text.String()
}

// readOne reads a project that has only one file.
func readOne(t *testing.T, name, text string) Result {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := Project(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestAFileThatIsTooLarge(t *testing.T) {
	t.Parallel()
	for name, text := range map[string]string{"requirements.txt": "", ".tool-versions": "", "pnpm-lock.yaml": "", "yarn.lock": "", "package-lock.json": "{}"} {
		largest := text + strings.Repeat(" ", maxTextSize-len(text))
		if result := readOne(t, name, largest); len(result.Problems) != 0 {
			t.Errorf("%s, at the limit: problems = %q", name, result.Problems)
		}
		want := []string{name + ": larger than 8 MB, the limit for such a file"}
		if ext := path.Ext(name); ext == ".lock" || ext == ".json" { // these can have 64 MB
			want = nil
		}
		if result := readOne(t, name, largest+" "); !slices.Equal(result.Problems, want) {
			t.Errorf("%s: problems = %q, want %q", name, result.Problems, want)
		}
	}
}

// Without the limits, larger ones of these files end the program, take all of
// its memory, or keep it busy for days.
func TestFilesWithAnOddShape(t *testing.T) {
	t.Parallel()
	numbered := func(format string) func(int) string {
		return func(i int) string {
			return strings.ReplaceAll(strings.ReplaceAll(format, "OLD", strconv.Itoa(i-1)), "NEW", strconv.Itoa(i))
		}
	}
	for name, tt := range map[string]struct{ file, text string }{
		"TOML, lists in lists":            {"Cargo.lock", "x = " + strings.Repeat("[", 1000)},
		"TOML, tables in tables":          {"poetry.lock", "x = " + strings.Repeat("{a = ", 1000)},
		"TOML, a long key":                {"uv.lock", "x" + strings.Repeat(".a", 1000) + " = 1"},
		"TOML, a long header":             {"pdm.lock", "[x" + strings.Repeat(" . \"a\"", 1000) + "]"},
		"TOML, long keys in tables":       {"Cargo.lock", "x = " + strings.Repeat("{a.a.a = ", 20)},
		"TOML, behind strings":            {"Cargo.lock", `x = ["", '', "\"", '\', """\\"""""", '''\''''', ` + strings.Repeat("[", 1000)},
		"TOML, behind comments":           {"Cargo.lock", "# \"\"\"\nx = [ # '''\n" + strings.Repeat("[", 1000)},
		"TOML, too many tables":           {"Cargo.lock", strings.Repeat("[[x]]\n", 500_001)},
		"YAML, lists in lists":            {"pnpm-lock.yaml", "x: " + strings.Repeat("[", 1000)},
		"YAML, tables in tables":          {"compose.yaml", "x: " + strings.Repeat("{a: ", 1000)},
		"YAML, lists in lists by lines":   {"compose.yaml", "x:\n  " + strings.Repeat("- ", 1000) + "a"},
		"YAML, tables in tables by line":  {"compose.yaml", lines(1000, func(i int) string { return strings.Repeat(" ", i) + "a:" })},
		"YAML, too many keys":             {"pnpm-lock.yaml", "x:\n" + lines(50_001, numbered("  aNEW: 1"))},
		"YAML, too many keys in a list":   {"compose.yaml", "- a: 1\n" + lines(50_001, numbered("  aNEW: 1"))},
		"YAML, too many keys in brackets": {"compose.yaml", "x: [\n" + lines(50_001, numbered("  aNEW: 1")) + "  ]"},
		"YAML, too many keys with a mark": {"compose.yaml", strings.Repeat("? a\n", 50_001)},
		"YAML, too many ends":             {"compose.yaml", strings.Repeat("a\n...\n", 50_001)},
		"YAML, too many documents":        {"compose.yaml", strings.Repeat("---\na\n", 50_001)},
		"YAML, too many anchors":          {"compose.yaml", "x: " + strings.Repeat("&a !a ", 5001) + "x"},
		"YAML, too many copies": {"pnpm-lock.yaml", "x: &x\n" + lines(2000, numbered("  aNEW: 1")) +
			"importers:\n" + lines(2000, numbered("  aNEW: {dependencies: *x}"))},
		"YAML, too many question marks":       {"compose.yaml", strings.Repeat("? ", 1_400_000)},
		"YAML, a long key above many entries": {"pnpm-lock.yaml", strings.Repeat("k", 50_000) + ":\n" + strings.Repeat("- 1\n", 5000)},
		"YAML, keys that belong to tags":      {"pnpm-lock.yaml", "x:\n" + lines(9_000, numbered("- !a\nkNEW:"))},
		"YAML, tables that belong to tags":    {"compose.yaml", strings.Repeat("a:\n- a:\n  - a:\n    - a:\n      - !b\n", 1000)},
		"YAML, copies that double":            {"compose.yaml", doubled(22) + "services: {web: *x22}"},
		"YAML, too many words":                {"compose.yaml", "x: [" + strings.Repeat("1,", 1_500_001) + "]"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			result := readOne(t, tt.file, tt.text)
			if want := tt.file + ": " + errShape.Error(); len(result.Problems) != 1 || result.Problems[0] != want {
				t.Errorf("problems = %.300q, want %q", result.Problems, want)
			}
		})
	}
}

// The library takes many odd files, and what it makes of them is not what the
// columns say. Each of these texts would hide its long keys from the count.
func TestLongKeysAreCounted(t *testing.T) {
	t.Parallel()
	for name, text := range map[string]string{
		"a list":                 "KEY:\n- 1\n- 2\n",
		"a key of a tag":         "- !a\nKEY:\n",
		"a key of an anchor":     "- &a\nKEY:\n",
		"a key with an anchor":   "&a KEY:\n- &a !b\n",
		"a key with a tag":       "- &a\n!b KEY:\n",
		"an alias as a key":      "KEY: !a\n*b :\n",
		"a dash without a value": "-\n&a KEY:\n",
		"a block as a key":       "- !a\n>\n  KEY\n:\n",
		"a question mark":        "? KEY\n: a: 1\n  b: 2\n  c: 3\n  d: 4\n  e: 5\n  f: 6\n  g: 7\n",
		"an empty question mark": " ? \nKEY: !a\n",
		"brackets":               "KEY: [1, 2, 3, 4, 5, 6, 7, {a: [8, 9, 10]}]\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tokens := yamlTokens([]byte(lines(60, func(i int) string {
				return strings.ReplaceAll(strings.TrimSuffix(text, "\n"), "KEY", strings.Repeat("k", 100)+strconv.Itoa(i))
			})))
			file, err := yamlparser.Parse(tokens, 0)
			if err != nil {
				t.Fatal(err)
			}
			paths, counted := 0, measureYAML(tokens).paths
			ast.Walk(yamlPaths{&paths}, file.Docs[0].Body)
			if paths > 4*counted {
				t.Errorf("%d letters in paths, but only %d are counted", paths, counted)
			}
		})
	}
}

// doubled has twice as many values in each line as in the one before.
func doubled(count int) string {
	return "x0: &x0 {a: 1}\n" + lines(count, func(i int) string { return fmt.Sprintf("x%d: &x%d {<<: [*x%d, *x%d]}", i, i, i-1, i-1) })
}

func TestCopiesAreCountedUpToTheLimit(t *testing.T) {
	t.Parallel()
	for count, want := range map[int]bool{5: false, 80: true} { // no number is large enough for 80
		file, err := yamlparser.Parse(yamlTokens([]byte(doubled(count))), 0)
		if err != nil {
			t.Fatal(err)
		}
		aliases := yamlAliases{sizes: map[string]int{}}
		aliases.size(file.Docs[0].Body)
		if got := aliases.copies > maxCopies; got != want {
			t.Errorf("%d lines have %d copies", count, aliases.copies)
		}
	}
}

// Everything that package managers and people write stays far below the limits.
func TestFilesWithAUsualShape(t *testing.T) {
	t.Parallel()
	block := func(count int, format string) string {
		return lines(count, func(i int) string { return strings.ReplaceAll(format, "NEW", strconv.Itoa(i)) })
	}
	for name, tt := range map[string]struct {
		file, text string
		want       int
	}{
		"TOML": {"Cargo.lock", block(3000, `[[package]]
name = "aNEW"
version = "1.0.NEW"
source = "registry+https://crates.example.com" # not "['''
dependencies = [
 "b 1.0.0",
]`), 3000},
		"TOML, the deepest that a tool writes": {"uv.lock", `[tool.a.b.c]
d.e = [{f = [[{g.h = [1.5, 2.5]}]]}]
[[package]]
name = "a"
version = "1.0.0"
`, 1},
		"YAML": {"pnpm-lock.yaml", "lockfileVersion: '9.0'\npackages:\n" + block(3000, `  aNEW@1.0.NEW:
    resolution: {integrity: sha512-a==}
    engines: {node: '>=18'}
    deprecated: 'See [1: "x"'
`), 3000},
		"YAML, a table in one line": {"compose.yaml", "services: {web: {image: nginx:1.27.1, environment: {" + strings.ReplaceAll(block(300, "KEY_NEW: 1,"), "\n", " ") + "}}}", 1},
		"YAML, aliases": {"compose.yaml", "x-common: &common\n  restart: always\n  deploy: {resources: {limits: {cpus: '1'}}}\nservices:\n" + block(300, `  webNEW:
    <<: *common
    image: nginx:1.27.NEW
    command: [a, "b: ["]
    volumes:
    - type: bind`), 300},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if result := readOne(t, tt.file, tt.text); len(result.Problems) > 0 || len(result.Components) != tt.want {
				t.Errorf("problems = %.300q, %d components", result.Problems, len(result.Components))
			}
		})
	}
}

// The library must not find more than the look at the file did, because that
// decides whether the library may read it.
func FuzzTOMLShape(f *testing.F) {
	for _, text := range []string{
		"a = [[[[1]]]]", "a.b.c = {d.e = {f = [1.5, 2.5]}}", "[a . b.\"c\"]\nd = 1\n[[e.f]]\ng = {}", "# \"\"\"\na = [ # '''\n[[[1]]]]",
		`a = ["", '', "\"", '\', """\\"""""", '''\''''', [[[1]]]]`, "a = \"\"\"\n\\\"\"\"\"\"\"\nb = '''\n'''''\nc = [[[1]]]", "a = 1979-05-27 07:32:00.5\r\n",
	} {
		f.Add([]byte(text))
	}
	f.Fuzz(func(t *testing.T, text []byte) {
		depth, tables := tomlShape(text)
		var content map[string]any
		if depth > maxNesting || tables > 10_000 || toml.Unmarshal(text, &content) != nil {
			return
		}
		levels, count := tomlContent(content)
		if levels-1 > 2*depth || count-1 > tables { // a header and a key below it add up
			t.Errorf("%d levels and %d tables, but the shape is %d and %d", levels-1, count-1, depth, tables)
		}
	})
}

// tomlContent returns how many levels a value has, and how many lists and tables.
func tomlContent(value any) (levels, count int) {
	add := func(inner any) {
		below, more := tomlContent(inner)
		levels, count = max(levels, below), count+more
	}
	switch value := value.(type) {
	case map[string]any:
		for _, inner := range value {
			add(inner)
		}
	case []map[string]any:
		for _, inner := range value {
			add(inner)
		}
	case []any:
		for _, inner := range value {
			add(inner)
		}
	default:
		return 0, 0
	}
	return levels + 1, count + 1
}

func FuzzYAMLShape(f *testing.F) {
	for _, text := range []string{
		"a: [[[[1]]]]", "a:\n- b:\n  - c: {d: [e: 1]}\n    f: 1\n", "- - - a: 1\n      b: 2\n", "? a\n: b\n? - c\n: - d\n", "---\na: 1\n...\n---\nb: |\n  c: [\n  d\n",
		"a: &a [1, 2]\nb: &b [*a, *a]\nc: [*b, *b]\n", "a: &a {x: 1}\nb: {<<: [*a, *a], y: 2}\n", "&a a: 1\n!b b: 2\n\"c\": 'd: ['\n{e: f}: g\n", "a: # [\n  \"b: [\n  c\"\n",
		"a: 1\nb\n c: 2\n\"d\n  e\": 3\n", "a:\n-\nb:\n-\nc:\n- d\n",
		"a: !b\nc: !b\nd: !b\ne: 1\n", "a: [\nb: 1\nc: 2\n]\nd: {\n e: 1, f: [g: 1,\n h: 2\n]}\n", "a: &a b\n*a : 1\nc: 2\n",
		"a:\n- !b\nc:\n- &d\ne:\n-\n", "&a b:\n- &c !d\n&e f:\n- g\n", "  |\n 0\n: 0:", "a: !b\n ? \nc: !d\n ? \ne: f\n",
		"a:\n- a:\n  - !b\na:\n- a:\n  - 1\n",
	} {
		f.Add([]byte(text))
	}
	f.Fuzz(func(t *testing.T, text []byte) {
		file, err := ParseYAML(text)
		if err != nil {
			return
		}
		tokens, paths := yamlTokens(text), 0
		shape := measureYAML(tokens)
		for _, document := range file.Docs {
			if document.Body == nil {
				continue // nothing but comments
			}
			levels, longest := yamlContent(document.Body)
			// The library takes all lines below a tag without a value for its value,
			// also those further to the left. So each mark can add the whole depth.
			if levels > 2*(shape.depth*(shape.marks+1)+shape.marks) || longest > shape.entries+shape.marks+shape.depth { // a list can start in the column of its key
				t.Errorf("%d levels and %d entries, but the shape is %d and %d, with %d marks", levels, longest, shape.depth, shape.entries, shape.marks)
			}
			ast.Walk(yamlPaths{&paths}, document.Body)
			var content any
			aliases := yamlAliases{sizes: map[string]int{}}
			if size := aliases.size(document.Body); yaml.NodeToValue(document.Body, &content) == nil && yamlSize(content) > size {
				t.Errorf("%d values, but %d were expected", yamlSize(content), size)
			}
		}
		// A word can stand for some values: a table, its entry, and the key.
		if paths > 4*shape.paths+20*(len(tokens)+1) {
			t.Errorf("%d letters in paths, but the shape has %d", paths, shape.paths)
		}
	})
}

// yamlPaths adds up the letters in the paths of all nodes.
type yamlPaths struct{ letters *int }

func (p yamlPaths) Visit(node ast.Node) ast.Visitor {
	*p.letters += len(node.GetPath())
	return p
}

// yamlContent returns how many levels a node has, and how many entries its
// longest list or table. Those in brackets do not count for the second number.
func yamlContent(node ast.Node) (levels, longest int) {
	add := func(inner ast.Node) {
		below, entries := yamlContent(inner)
		levels, longest = max(levels, below), max(longest, entries)
	}
	switch node := node.(type) {
	case *ast.AnchorNode:
		return yamlContent(node.Value)
	case *ast.TagNode:
		return yamlContent(node.Value)
	case *ast.MappingKeyNode:
		return yamlContent(node.Value)
	case *ast.MappingNode:
		for _, entry := range node.Values {
			add(entry.Key)
			add(entry.Value)
		}
		if !node.IsFlowStyle {
			longest = max(longest, len(node.Values))
		}
	case *ast.SequenceNode:
		for _, entry := range node.Values {
			add(entry)
		}
		if !node.IsFlowStyle {
			longest = max(longest, len(node.Values))
		}
	default:
		return 0, 0
	}
	return levels + 1, longest
}

func yamlSize(value any) int {
	size := 1
	switch value := value.(type) {
	case map[string]any:
		for _, inner := range value {
			size += yamlSize(inner)
		}
	case []any:
		for _, inner := range value {
			size += yamlSize(inner)
		}
	}
	return size
}
