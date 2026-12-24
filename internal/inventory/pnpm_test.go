package inventory

import (
	"slices"
	"strings"
	"testing"
)

// The key of such a package is its address, so name and version stand elsewhere.
func TestPnpmPackagesFromAnAddress(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct{ entry, want string }{
		"an archive on GitHub":               {"'@acme/tool@https://codeload.github.com/acme/tool/tar.gz/0a1b2c':\n    resolution: {tarball: https://codeload.github.com/acme/tool/tar.gz/0a1b2c}\n    version: 1.2.0\n", "@acme/tool@1.2.0"},
		"a Git repository":                   {"tool@git+ssh://git@git.example.test/acme/tool.git#0a1b2c:\n    resolution: {commit: 0a1b2c, repo: ssh://git@git.example.test/acme/tool.git, type: git}\n    version: 1.2.0\n", "tool@1.2.0"},
		"an archive of the project":          {"left@file:archives/left-1.0.0.tgz:\n    resolution: {integrity: x, tarball: file:archives/left-1.0.0.tgz}\n    version: 1.0.0\n", "left@1.0.0"},
		"a release before version 9":         {"'@registry.npmjs.org/left/-/left-1.0.0.tgz':\n    resolution: {tarball: https://registry.npmjs.org/left/-/left-1.0.0.tgz}\n    name: left\n    version: 1.0.0\n", "left@1.0.0"},
		"a repository before version 9":      {"github.com/acme/tool/0a1b2c:\n    resolution: {tarball: https://codeload.github.com/acme/tool/tar.gz/0a1b2c}\n    name: '@acme/tool'\n    version: 1.2.0\n", "@acme/tool@1.2.0"},
		"a folder of the project":            {"own@file:packages/own:\n    resolution: {directory: packages/own, type: directory}\n    version: 1.0.0\n", ""},
		"Node.js":                            {"node@runtime:24.4.1:\n    resolution: {type: variations}\n    version: 24.4.1\n", ""},
		"an address that names no package":   {"https://ci:word@git.example.test/left-1.0.0.tgz:\n    version: 1.0.0\n", ""},
		"a host that names no package":       {"'@git.example.test/acme/left-1.0.0.tgz':\n    version: 1.0.0\n", ""},
		"a repository that names no package": {"github.com/acme/tool/0a1b2c:\n    version: 1.0.0\n", ""},
		"a path that names no package":       {"acme/left@file:left-1.0.0.tgz:\n    version: 1.0.0\n", ""},
		"a server that names no package":     {"git@git.example.test+acme/tool/0a1b2c:\n    version: 1.0.0\n", ""},
		"a package without a version":        {"left@https://git.example.test/left.tgz:\n    resolution: {tarball: https://git.example.test/left.tgz}\n", ""},
	} {
		result := readOne(t, "pnpm-lock.yaml", "packages:\n  "+tt.entry)
		if got := releases(result.Components); got != tt.want || len(result.Problems) != 0 {
			t.Errorf("%s: got %q, want %q, problems = %q", name, got, tt.want, result.Problems)
		}
	}
}

func TestPnpmDirect(t *testing.T) {
	t.Parallel()
	const packages = "packages:\n  ui@1.0.0: {}\n  ui@2.0.0: {}\n"
	tests := []struct {
		name, text string
		want       []string
	}{
		{"version 9", "importers:\n  .:\n    dependencies:\n      ui: {specifier: ^1.0.0, version: 1.0.0}\n      other: {specifier: ^3.0.0, version: 3.0.0}\n" + packages, []string{"1.0.0"}},
		{"version 9 with a peer", "importers:\n  .:\n    devDependencies:\n      ui: {specifier: ^1.0.0, version: 1.0.0(react@19.0.0)(vue@3.5.0)}\n" + packages, []string{"1.0.0"}},
		{"version 6", "dependencies:\n  ui:\n    specifier: ^1.0.0\n    version: 1.0.0(react@19.0.0)\npackages:\n  /ui@1.0.0(react@19.0.0): {}\n", []string{"1.0.0"}},
		{"version 5", "specifiers:\n  ui: ^1.0.0\ndevDependencies:\n  ui: 1.0.0\npackages:\n  /ui/1.0.0: {}\n", []string{"1.0.0"}},
		{"version 5 with a peer", "optionalDependencies:\n  ui: 1.0.0-rc.1_react@19.0.0\npackages:\n  /ui/1.0.0-rc.1_react@19.0.0: {}\n", []string{"1.0.0-rc.1"}},
		{
			"a workspace",
			"importers:\n  a:\n    dependencies:\n      ui: {version: 10.0.0}\n  b:\n    optionalDependencies:\n      ui: {version: 9.0.0}\n  c:\n    devDependencies:\n      ui: {version: 10.0.0}\n",
			[]string{"9.0.0", "10.0.0"},
		},
		{
			"no versions",
			"importers:\n  a:\n    dependencies:\n      ui: {version: 'link:../my_ui'}\n  b:\n    dependencies:\n      ui: {version: other@1.0.0(react@19.0.0)}\n",
			[]string{"link:../my_ui", "other@1.0.0(react@19.0.0)"},
		},
		{
			"an address",
			"importers:\n  .:\n    dependencies:\n      ui: {version: 'https://ci:word@example.test/ui.tgz(react@19.0.0)'}\npackages:\n  ui@https://ci:word@example.test/ui.tgz: {version: 1.2.0}\n",
			[]string{"1.2.0"},
		},
		{
			"an address before version 9",
			"dependencies:\n  ui: '@example.test/ui.tgz'\npackages:\n  '@example.test/ui.tgz': {name: ui, version: 1.2.0}\n",
			[]string{"1.2.0"},
		},
		{
			"an address of another package",
			"importers:\n  .:\n    dependencies:\n      ui: {version: 'other@https://ci:word@example.test/ui.tgz'}\npackages:\n  other@https://ci:word@example.test/ui.tgz: {version: 1.2.0}\n",
			[]string{"an address"},
		},
		{
			"an old release behind a new number",
			"importers:\n  .:\n    dependencies:\n      ui: {version: 2.0.0}\npackages:\n  ui@2.0.0: {resolution: {tarball: 'https://registry.npmjs.org/ui/-/ui-1.0.0.tgz'}}\n",
			[]string{"1.0.0"},
		},
		{"two documents", "importers:\n  .:\n    configDependencies: {}\n---\nimporters:\n  .:\n    dependencies:\n      ui: {version: 1.0.0}\n", []string{"1.0.0"}},
		{"only other packages use it", "importers:\n  .:\n    dependencies:\n      other: {version: 3.0.0}\n" + packages, nil},
		{"a broken file", "importers: [ui\n", nil},
		{"an empty file", "", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := PnpmDirect([]byte(tt.text), "ui"); !slices.Equal(got, tt.want) {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

// TestPnpmBrokenDocument checks that a document that cannot be read fails the
// whole file. Then no package is taken as development, and the report shows
// the problem.
func TestPnpmBrokenDocument(t *testing.T) {
	t.Parallel()
	for name, second := range map[string]string{
		"syntax":             "packages:\n  a@1.0.0: {\n",
		"wrong shape":        "packages: [a@1.0.0]\n",
		"after a good one":   pnpmLock9 + "---\nimporters: 1\n",
		"after an empty one": "packages:\n  a@1.0.0: {}\n---\n---\nnothing\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			writeFile(t, dir, "pnpm-lock.yaml", pnpmOwn+second)
			result, err := Project(dir, Options{})
			if err != nil {
				t.Fatal(err)
			}
			if len(result.Components) > 0 || len(result.Problems) != 1 || !strings.HasPrefix(result.Problems[0], "pnpm-lock.yaml: invalid YAML") {
				t.Errorf("components %s, problems %v", scoped(result.Components), result.Problems)
			}
		})
	}
}

// TestPnpmDocuments checks that no document of a lockfile is skipped. The
// decoder stops at an empty document, which hid every package after it.
func TestPnpmDocuments(t *testing.T) {
	t.Parallel()
	const a, b = "packages:\n  a@1.0.0: {}\n", "packages:\n  b@1.0.0: {}\n"
	tests := []struct {
		name, text string
		want       []string
	}{
		{"empty document first", "---\n---\n" + a, []string{"a@1.0.0"}},
		{"empty document after one without packages", "lockfileVersion: '9.0'\n---\n---\n" + a, []string{"a@1.0.0"}},
		{"comment-only document", b + "---\n# comment\n---\n" + a, []string{"a@1.0.0", "b@1.0.0"}},
		{"empty documents last", a + "---\n---\n", []string{"a@1.0.0"}},
		{"directive", "%YAML 1.2\n---\n" + a, []string{"a@1.0.0"}},
		{"directive for each document", "%YAML 1.2\n---\n" + b + "...\n%YAML 1.2\n---\n" + a, []string{"a@1.0.0", "b@1.0.0"}},
		{"flow mapping on the marker line", "--- {}\n---\n" + a, []string{"a@1.0.0"}},
		{"comment on the marker line", b + "--- # comment\n--- # project\n" + a, []string{"a@1.0.0", "b@1.0.0"}},
		{"anchor on the marker line", "---\n--- &all\n" + a, []string{"a@1.0.0"}},
		{"end marker", b + "...\n" + a, []string{"a@1.0.0", "b@1.0.0"}},
		{"end marker and empty documents", b + "... # done\n---\n...\n---\n" + a + "...\n", []string{"a@1.0.0", "b@1.0.0"}},
		{"markers in a block scalar", "note: |\n  one\n  ---\n  ...\n" + a + "---\n" + b, []string{"a@1.0.0", "b@1.0.0"}},
		{"marker in a block scalar of a package", "packages:\n  a@1.0.0:\n    note: |\n      one\n      ---\n  b@1.0.0: {}\n", []string{"a@1.0.0", "b@1.0.0"}},
		{"dashes that are no marker", "---x: 1\n----: 1\n" + a, []string{"a@1.0.0"}},
		{"Windows line ends", strings.ReplaceAll(b+"---\n---\n"+a, "\n", "\r\n"), []string{"a@1.0.0", "b@1.0.0"}},
		{"old Mac line ends", strings.ReplaceAll(b+"---\n---\n"+a, "\n", "\r"), []string{"a@1.0.0", "b@1.0.0"}},
		{"lone marker", "---\n", nil},
		{"lone marker without a line end", "---", nil},
		{"only comments and directives", "# comment\n%YAML 1.2\n---\n# comment\n...\n", nil},
		{"empty file", "", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			components, err := parsePnpmLock("pnpm-lock.yaml", []byte(tt.text))
			if err != nil {
				t.Fatal(err)
			}
			if got := describe(components); !slices.Equal(got, tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

// TestPnpmUnreadableDocument checks that a part of the file that is not one
// readable document fails the file, wherever it is.
func TestPnpmUnreadableDocument(t *testing.T) {
	t.Parallel()
	const a, b = "packages:\n  a@1.0.0: {}\n", "packages:\n  b@1.0.0: {}\n"
	for name, text := range map[string]string{
		"scalar after an empty document":       b + "---\n---\nnothing\n",
		"broken after an empty document":       b + "---\n---\npackages: {\n",
		"directive without a document":         b + "...\n%YAML 1.2\n",
		"text after an end marker":             b + "...x\n" + a,
		"block scalar on the marker line":      b + "--- |\n  text\n",
		"tag on the marker line":               b + "--- !lock\n" + a, // the decoder reads no tag on a mapping
		"tag without a document":               b + "--- !lock\n",
		"marker in a quoted scalar":            "note: \"one\n---\n  two\"\n" + a,
		"marker in a flow sequence":            "note: [\n---\n]\n" + a,
		"end marker in a quoted scalar":        "note: \"one\n...two: \"\n" + a,
		"end marker in a single-quoted scalar": "note: 'one\n...two: '\n" + a,
		"end marker in a flow sequence":        "note: [one,\n...two]\n" + a,
		"content on the line of a marker":      "--- " + a,
		"wrong shape in the last document":     a + "---\n---\n---\npackages: [b@1.0.0]\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			components, err := parsePnpmLock("pnpm-lock.yaml", []byte(text))
			if err == nil || !strings.HasPrefix(err.Error(), "invalid YAML") || len(components) > 0 {
				t.Errorf("components %v, error %v", describe(components), err)
			}
		})
	}
}
