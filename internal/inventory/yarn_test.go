package inventory

import (
	"encoding/json"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const (
	yarnClassicLock = `# yarn lockfile v1

left@^1.0.0:
  version "1.0.0"
  dependencies:
    pad "^2.0.0"
  optionalDependencies:
    native "^4.0.0"
    absent "^1.0.0"

"pad@>= 1.0.0 < 2", pad@^1.0.0:
  version "1.5.0"

pad@^2.0.0:
  version "2.0.0"

native@^4.0.0:
  version "4.0.0"

"@scope/widget@^5.0.0":
  version "5.0.0"
  dependencies:
    "@scope/core" "^5.0.0"

"@scope/core@^5.0.0":
  version "5.0.0"

renamed@npm:real@^2.0.0:
  version "2.0.0"

tool@^3.0.0:
  version "3.0.0"
  dependencies:
    pad ">= 1.0.0 < 2"
    lint "^6.0.0"

lint@^6.0.0:
  version "6.0.0"

pinned@1.0.0:
  version "1.0.0"

orphan@^7.0.0:
  version "7.0.0"
`
	yarnBerryLock = `__metadata:
  version: 8

"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."
  dependencies:
    tool: "npm:^3.0.0"
  languageName: unknown
  linkType: soft

"ui@npm:^1.0.0, ui@workspace:*, ui@workspace:packages/ui":
  version: 0.0.0-use.local
  resolution: "ui@workspace:packages/ui"
  dependencies:
    left: "npm:^1.0.0"
    lint: "npm:^6.0.0"
    patched: "npm:^8.0.0"
  languageName: unknown
  linkType: soft

"left@npm:^1.0.0":
  version: 1.0.0
  resolution: "left@npm:1.0.0"
  dependencies:
    pad: "npm:^2.0.0"
  peerDependencies:
    host: "*"
    absent: "*"
  bin:
    left: bin.js
  checksum: x

"pad@npm:2.0.0":
  version: 2.0.0
  resolution: "pad@npm:2.0.0"

"pad@npm:^1.0.0":
  version: 1.5.0
  resolution: "pad@npm:1.5.0"

"patched@npm:^8.0.0":
  version: 8.0.0
  resolution: "patched@npm:8.0.0"

"patched@patch:patched@npm%3A^8.0.0#./fix.patch":
  version: 8.0.0
  resolution: "patched@patch:patched@npm%3A8.0.0#./fix.patch::version=8.0.0&hash=abc"

"tool@npm:^3.0.0":
  version: 3.0.0
  resolution: "tool@npm:3.0.0"
  dependencies:
    ui: "workspace:*"
    plugin: "npm:^1.0.0"
  dependenciesMeta:
    plugin:
      optional: true

"plugin@npm:^1.0.0":
  version: 1.0.0
  resolution: "plugin@npm:1.0.0"

"lint@npm:^6.0.0":
  version: 6.0.0
  resolution: "lint@npm:6.0.0"

"host@npm:^4.0.0":
  version: 4.0.0
  resolution: "host@npm:4.0.0"

"alias@npm:real@^2.0.0":
  version: 2.0.0
  resolution: "real@npm:2.0.0"
`
	// In yarnLostLock and yarnLostManifest a member needs left to run, and the
	// project itself needs it only for development.
	yarnLostLock     = "left@^1.0.0:\n  version \"1.0.0\"\n\ntool@^3.0.0:\n  version \"3.0.0\"\n"
	yarnLostManifest = `"devDependencies":{"left":"^1.0.0","tool":"^3.0.0"}}`
	yarnFound        = "left@1.0.0 tool@3.0.0(dev)"
	yarnLost         = "left@1.0.0(?) tool@3.0.0(?)"
)

func TestYarnScopes(t *testing.T) {
	t.Parallel()
	packages := "\"left@npm:^1.0.0\":\n  version: 1.0.0\n  resolution: \"left@npm:1.0.0\"\n\n\"tool@npm:^3.0.0\":\n  version: 3.0.0\n  resolution: \"tool@npm:3.0.0\"\n"
	berry := func(entries, packages string) string {
		return "__metadata:\n  version: 8\n\n\"app@workspace:.\":\n  version: 0.0.0-use.local\n  resolution: \"app@workspace:.\"\n\n" + entries + packages
	}
	member := "\"ui@workspace:skipped\":\n  version: 0.0.0-use.local\n  resolution: \"ui@workspace:skipped\"\n\n"
	tests := []struct {
		name       string
		files      map[string]string
		production []string
		want       string
	}{
		{
			"classic",
			map[string]string{
				"yarn.lock":    yarnClassicLock,
				"package.json": `{"dependencies":{"left":"^1.0.0"},"devDependencies":{"tool":"^3.0.0"}}`,
			},
			nil,
			"@scope/core@5.0.0(?) @scope/widget@5.0.0(?) left@1.0.0 lint@6.0.0(dev) native@4.0.0 orphan@7.0.0(?) pad@1.5.0(dev) pad@2.0.0 pinned@1.0.0(?) real@2.0.0(?) tool@3.0.0(dev)",
		},
		{
			"classic, all in production",
			map[string]string{
				"yarn.lock":    yarnClassicLock,
				"package.json": `{"dependencies":{"left":"^1.0.0"},"devDependencies":{"tool":"^3.0.0"}}`,
			},
			[]string{"devDependencies"},
			"@scope/core@5.0.0(?) @scope/widget@5.0.0(?) left@1.0.0 lint@6.0.0 native@4.0.0 orphan@7.0.0(?) pad@1.5.0 pad@2.0.0 pinned@1.0.0(?) real@2.0.0(?) tool@3.0.0",
		},
		{
			"classic with workspaces",
			map[string]string{
				"yarn.lock":    yarnClassicLock,
				"package.json": `{"name":"app","workspaces":["packages/*"],"devDependencies":{"tool":"^3.0.0"}}`,
				// The range of pinned is not in the lockfile, as after a resolution.
				"packages/api/package.json": `{"name":"api","dependencies":{"left":"^1.0.0","ui":"*","pinned":"^0.9.0"}}`,
				"packages/ui/package.json":  `{"name":"ui","dependencies":{"@scope/widget":"^5.0.0"},"optionalDependencies":{"renamed":"npm:real@^2.0.0"},"devDependencies":{"left":"^1.0.0"}}`,
				// None of these is a member.
				"packages/ui/fixtures/broken/package.json":    `{"dependencies":{"lint":"^6.0.0"}}`,
				"packages/api/node_modules/lint/package.json": `{"dependencies":{"lint":"^6.0.0"}}`,
				"node_modules/lint/package.json":              `{"dependencies":{"lint":"^6.0.0"}}`,
				"skipped/package.json":                        `{"dependencies":{"lint":"^6.0.0"}}`,
			},
			nil,
			"@scope/core@5.0.0 @scope/widget@5.0.0 left@1.0.0 lint@6.0.0(dev) native@4.0.0 orphan@7.0.0(?) pad@1.5.0(dev) pad@2.0.0 pinned@1.0.0 real@2.0.0 tool@3.0.0(dev)",
		},
		{
			"classic with workspaces as an object",
			map[string]string{
				"yarn.lock":             yarnLostLock,
				"package.json":          `{"workspaces":{"packages":["apps/**"]},` + yarnLostManifest,
				"apps/a/b/package.json": `{"dependencies":{"left":"^1.0.0"}}`,
			},
			nil, yarnFound,
		},
		{
			"berry with workspaces",
			map[string]string{
				"yarn.lock":                yarnBerryLock,
				"package.json":             `{"name":"app","workspaces":["packages/*"],"devDependencies":{"tool":"^3.0.0"}}`,
				"packages/ui/package.json": `{"name":"ui","dependencies":{"left":"^1.0.0","patched":"^8.0.0"},"devDependencies":{"lint":"^6.0.0"}}`,
			},
			nil,
			// left asks for pad ^2.0.0, which a resolution replaced, so every
			// pad counts. Whoever uses left brings host along.
			"host@4.0.0 left@1.0.0 lint@6.0.0(dev) pad@1.5.0 pad@2.0.0 patched@8.0.0 plugin@1.0.0(dev) real@2.0.0(?) tool@3.0.0(dev)",
		},
		{
			"berry, all in production",
			map[string]string{
				"yarn.lock":                yarnBerryLock,
				"package.json":             `{"name":"app","workspaces":["packages/*"],"devDependencies":{"tool":"^3.0.0"}}`,
				"packages/ui/package.json": `{"name":"ui","dependencies":{"left":"^1.0.0","patched":"^8.0.0"},"devDependencies":{"lint":"^6.0.0"}}`,
			},
			[]string{"devDependencies"},
			"host@4.0.0 left@1.0.0 lint@6.0.0 pad@1.5.0 pad@2.0.0 patched@8.0.0 plugin@1.0.0 real@2.0.0(?) tool@3.0.0",
		},
		{
			"berry reads a member in an excluded folder",
			map[string]string{
				"yarn.lock":            berry(member, packages),
				"package.json":         `{"workspaces":["skipped"],` + yarnLostManifest,
				"skipped/package.json": `{"dependencies":{"left":"^1.0.0"}}`,
			},
			nil, yarnFound,
		},
		{
			"berry, a member without package.json",
			map[string]string{"yarn.lock": berry(member, packages), "package.json": `{` + yarnLostManifest},
			nil, yarnLost,
		},
		{
			"berry, a member with a broken package.json",
			map[string]string{"yarn.lock": berry(member, packages), "package.json": `{` + yarnLostManifest, "skipped/package.json": `{"dependencies":["left"]}`},
			nil, yarnLost,
		},
		{
			"berry, a member without its directory",
			map[string]string{
				"yarn.lock":    berry("\"ui@workspace:packages/ui\":\n  version: 0.0.0-use.local\n\n", packages),
				"package.json": `{` + yarnLostManifest,
			},
			nil, yarnLost,
		},
		{
			"berry without any member",
			map[string]string{
				"yarn.lock":    "__metadata:\n  version: 8\n\n\"left@npm:^1.0.0\":\n  version: 1.0.0\n  resolution: \"left@npm:1.0.0\"\n",
				"package.json": `{"devDependencies":{"left":"^1.0.0"}}`,
			},
			nil, "left@1.0.0(?)",
		},
		{
			"a broken package.json",
			map[string]string{"yarn.lock": "left@^1.0.0:\n  version \"1.0.0\"\n", "package.json": `{"devDependencies":["left"]}`},
			nil, "left@1.0.0(?)",
		},
		{
			// left asks for pad ^1.0.0, and so does tool. A resolution gives
			// left another pad, and the lockfile does not say so.
			"berry, a resolution for one package",
			map[string]string{
				"yarn.lock": berry("\"left@npm:^1.0.0\":\n  version: 1.0.0\n  resolution: \"left@npm:1.0.0\"\n  dependencies:\n    pad: \"npm:^1.0.0\"\n    \"@scope/pad\": \"npm:^1.0.0\"\n\n"+
					"\"tool@npm:^3.0.0\":\n  version: 3.0.0\n  resolution: \"tool@npm:3.0.0\"\n  dependencies:\n    pad: \"npm:^1.0.0\"\n    \"@scope/pad\": \"npm:^1.0.0\"\n\n"+
					"\"pad@npm:^1.0.0\":\n  version: 1.5.0\n  resolution: \"pad@npm:1.5.0\"\n\n\"pad@npm:2.0.0\":\n  version: 2.0.0\n  resolution: \"pad@npm:2.0.0\"\n\n"+
					"\"@scope/pad@npm:^1.0.0\":\n  version: 1.0.0\n  resolution: \"@scope/pad@npm:1.0.0\"\n\n\"@scope/pad@npm:2.0.0\":\n  version: 2.0.0\n  resolution: \"@scope/pad@npm:2.0.0\"\n\n", ""),
				"package.json": `{"resolutions":{"left/pad":"2.0.0","**/left@npm:^1.0.0/@scope/pad@npm:^1.0.0":"2.0.0"},"dependencies":{"left":"^1.0.0"},"devDependencies":{"tool":"^3.0.0","pad":"2.0.0","@scope/pad":"2.0.0"}}`,
			},
			nil, "@scope/pad@1.0.0 @scope/pad@2.0.0 left@1.0.0 pad@1.5.0 pad@2.0.0 tool@3.0.0(dev)",
		},
		{
			// Yarn installs its own patch for a few packages, and lists both.
			"berry, a patch that Yarn brings along",
			map[string]string{
				"yarn.lock": berry("\"tool@patch:tool@npm%3A^3.0.0#optional!builtin<compat/tool>\":\n  version: 3.0.0\n"+
					"  resolution: \"tool@patch:tool@npm%3A3.0.0#optional!builtin<compat/tool>::version=3.0.0&hash=ab\"\n\n", packages),
				"package.json": `{"dependencies":{"left":"^1.0.0"},"devDependencies":{"tool":"^3.0.0"}}`,
			},
			nil, yarnFound,
		},
		{
			"a dependency of a package is missing",
			map[string]string{
				"yarn.lock":    "left@^1.0.0:\n  version \"1.0.0\"\n  dependencies:\n    missing \"^1.0.0\"\n\ntool@^3.0.0:\n  version \"3.0.0\"\n",
				"package.json": `{"dependencies":{"left":"^1.0.0"},"devDependencies":{"tool":"^3.0.0"}}`,
			},
			nil, yarnLost,
		},
		{
			"all in production, a tool lacks a dependency",
			map[string]string{
				"yarn.lock":    "left@^1.0.0:\n  version \"1.0.0\"\n\ntool@^3.0.0:\n  version \"3.0.0\"\n  dependencies:\n    missing \"^1.0.0\"\n",
				"package.json": `{"dependencies":{"left":"^1.0.0"},"devDependencies":{"tool":"^3.0.0"}}`,
			},
			[]string{"devDependencies"},
			"left@1.0.0 tool@3.0.0",
		},
		{
			"a dependency of the project is missing",
			map[string]string{"yarn.lock": yarnLostLock, "package.json": `{"dependencies":{"missing":"^1.0.0"},` + yarnLostManifest},
			nil, yarnLost,
		},
		{
			"a dependency of the project with a resolution is missing",
			map[string]string{"yarn.lock": yarnLostLock, "package.json": `{"resolutions":{"missing":"2.0.0"},"dependencies":{"missing":"^1.0.0"},` + yarnLostManifest},
			nil, yarnLost,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			parent := t.TempDir()
			// A lockfile must not reach a package.json outside the project.
			writeFile(t, parent, "outside/package.json", `{"dependencies":{"lint":"^6.0.0","tool":"^3.0.0"}}`)
			for name, text := range tt.files {
				writeFile(t, parent, "project/web/"+name, text)
			}
			result, err := Project(filepath.Join(parent, "project"), Options{Exclude: []string{"**/skipped"}, Production: tt.production})
			if err != nil || len(result.Problems) > 0 {
				t.Fatal(err, result.Problems)
			}
			if got := scoped(result.Components); got != tt.want {
				t.Errorf("got  %s\nwant %s", got, tt.want)
			}
		})
	}
}

// A member that is not found must not turn what it runs with into
// development. Each case names the directories that hold a package.json which
// needs left to run. packages/api is a member that needs nothing.
func TestYarnScopesWithWorkspacePatterns(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, workspaces string
		members          []string
		want             string
	}{
		{"node_modules beside the members", `["packages/*"]`, []string{"packages/ui", "node_modules/x", "packages/ui/node_modules/x"}, yarnFound},
		{"node_modules below a pattern for every depth", `["**"]`, []string{"packages/ui", "node_modules/x", "packages/ui/node_modules/x"}, yarnFound},
		{"node_modules below a pattern for every depth of a folder", `{"packages":["packages/**"]}`, []string{"packages/ui", "packages/node_modules/x", "packages/ui/node_modules/x"}, yarnFound},
		{"a pattern that starts with ! takes no member out", `["packages/*","!packages/ui"]`, []string{"packages/ui"}, yarnFound},
		{"installed packages beside the members", `["packages/*"]`, []string{"packages/ui", "site-packages/x", "packages/ui/site-packages/x"}, yarnFound},
		{"braces", `["packages/{ui,api}"]`, []string{"packages/ui"}, yarnLost},
		{"a group of alternatives", `["packages/@(ui|api)"]`, []string{"packages/ui"}, yarnLost},
		{"brackets", `["packages/[tu]i"]`, []string{"packages/ui"}, yarnLost},
		{"an escape", `["packages/u\\i"]`, []string{"packages/ui"}, yarnLost},
		{"two stars inside a name", `["packages/u**"]`, []string{"packages/ui"}, yarnLost},
		{"an excluded member", `["packages/*"]`, []string{"packages/api", "packages/skipped"}, yarnLost},
		{"an excluded folder above a member", `["packages/*","skipped/*"]`, []string{"packages/api", "skipped/ui"}, yarnLost},
		{"a member under vendor", `["packages/*","vendor/*"]`, []string{"packages/api", "vendor/ui"}, yarnFound},
		{"a member among installed packages", `["packages/*","site-packages/*"]`, []string{"packages/api", "site-packages/ui"}, yarnLost},
		{"a member among installed packages at any depth", `["packages/**"]`, []string{"packages/api", "packages/site-packages/ui"}, yarnLost},
		{"a member in node_modules", `["*/*"]`, []string{"packages/api", "node_modules/ui"}, yarnLost},
		{"a pattern that matches nothing", `["packages/*","apps/*"]`, []string{"packages/api"}, yarnLost},
		{"a pattern that leaves the project", `["packages/*","../outside"]`, []string{"packages/api"}, yarnLost},
		{"a pattern that is not text", `["packages/*",7]`, []string{"packages/api"}, yarnLost},
		{"workspaces that are not a list", `"packages/*"`, []string{"packages/api"}, yarnLost},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			parent := t.TempDir()
			writeFile(t, parent, "outside/package.json", `{"dependencies":{"left":"^1.0.0"}}`)
			dir := filepath.Join(parent, "project")
			writeFile(t, dir, "web/yarn.lock", yarnLostLock)
			writeFile(t, dir, "web/package.json", `{"workspaces":`+tt.workspaces+`,`+yarnLostManifest)
			for _, member := range tt.members {
				writeFile(t, dir, "web/"+member+"/package.json", `{"dependencies":{"left":"^1.0.0"}}`)
			}
			writeFile(t, dir, "web/packages/api/package.json", `{}`)
			result, err := Project(dir, Options{Exclude: []string{"**/skipped"}})
			if err != nil || len(result.Problems) > 0 {
				t.Fatal(err, result.Problems)
			}
			if got := scoped(result.Components); got != tt.want {
				t.Errorf("got  %s\nwant %s", got, tt.want)
			}
		})
	}
}

// A member that the walk cannot reach must not turn what it runs with into
// development. packages/ui needs left to run.
func TestYarnScopesWithoutAMember(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		exclude []string
		// change runs on the project after its files are written.
		change func(t *testing.T, dir string)
		want   string
	}{
		{
			"a link to a member", nil,
			func(t *testing.T, dir string) {
				if err := os.Rename(filepath.Join(dir, "packages/ui"), filepath.Join(dir, "ui")); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("../ui", filepath.Join(dir, "packages/ui")); err != nil {
					t.Skip(err)
				}
			},
			yarnLost,
		},
		{
			"a link to the package.json of a member", nil,
			func(t *testing.T, dir string) {
				if err := os.Rename(filepath.Join(dir, "packages/ui/package.json"), filepath.Join(dir, "ui.json")); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("../../ui.json", filepath.Join(dir, "packages/ui/package.json")); err != nil {
					t.Skip(err)
				}
			},
			yarnFound,
		},
		{
			"a link that leaves the project", nil,
			func(t *testing.T, dir string) {
				if err := os.Symlink(t.TempDir(), filepath.Join(dir, "packages/outside")); err != nil {
					t.Skip(err)
				}
			},
			yarnLost,
		},
		{
			"a link to a file", nil,
			func(t *testing.T, dir string) {
				if err := os.Symlink("ui/package.json", filepath.Join(dir, "packages/notes")); err != nil {
					t.Skip(err)
				}
			},
			yarnFound,
		},
		{"a folder that cannot be read", nil, func(t *testing.T, dir string) { lock(t, filepath.Join(dir, "packages/ui")) }, yarnLost},
		{"a package.json that cannot be read", nil, func(t *testing.T, dir string) { lock(t, filepath.Join(dir, "packages/ui/package.json")) }, yarnLost},
		{"a folder that cannot be read where no member is", nil, func(t *testing.T, dir string) { lock(t, filepath.Join(dir, "packages/ui/fixtures")) }, yarnFound},
		{
			"a package.json that is not JSON", nil,
			func(t *testing.T, dir string) { writeFile(t, dir, "packages/ui/package.json", `{"dependencies":`) },
			yarnLost,
		},
		{"an excluded package.json", []string{"packages/ui/package.json"}, nil, yarnLost},
		{"an excluded folder", []string{"packages/ui"}, nil, yarnLost},
		{"an excluded folder where no member is", []string{"docs", "packages/ui/fixtures"}, nil, yarnFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			writeFile(t, dir, "yarn.lock", yarnLostLock)
			writeFile(t, dir, "package.json", `{"workspaces":["packages/*"],`+yarnLostManifest)
			writeFile(t, dir, "packages/ui/package.json", `{"dependencies":{"left":"^1.0.0"}}`)
			writeFile(t, dir, "packages/ui/fixtures/package.json", `{}`)
			writeFile(t, dir, "packages/api/package.json", `{}`) // so the pattern finds a member
			writeFile(t, dir, "docs/package.json", `{}`)
			if tt.change != nil {
				tt.change(t, dir)
			}
			result, err := Project(dir, Options{Exclude: tt.exclude})
			if err != nil {
				t.Fatal(err)
			}
			if got := scoped(result.Components); got != tt.want {
				t.Errorf("got  %s\nwant %s", got, tt.want)
			}
		})
	}
}

func TestYarnWorkspacesLeftOut(t *testing.T) {
	t.Parallel()
	// Every directory below has a package.json, so each could be a member.
	tests := []struct {
		pattern, unread string
		want            bool
	}{
		{"packages/*", "node_modules", true},
		{"packages/*", "packages/ui/node_modules", true},
		{"packages/*", "packages/ui/vendor", true},
		{"packages/*", "other", true},
		{"packages/*", ".git", true},
		{"packages/*", "packages", false},
		{"packages/*", "packages/vendor", false},
		{"packages/*", "packages/node_modules", false},
		{"packages/*/*", "packages/ui", false},
		{"packages/ui", "packages", false},
		// Yarn leaves out the node_modules of what the pattern matches.
		{"**", "node_modules", true},
		{"**", "packages/ui/node_modules", true},
		{"packages/**", "packages/node_modules", true},
		{"packages/**", "packages/ui/node_modules", true},
		{"**/packages/*", "packages/ui/node_modules", true},
		// It does take what a pattern finds deeper in node_modules.
		{"*", "node_modules", false},
		{"*/*", "node_modules", false},
		{"*/**", "node_modules", false},
		{"**/packages/*", "node_modules", false},
		{"packages/**/ui", "packages/api/node_modules", false},
		{"packages/*/node_modules/*", "packages/api/node_modules", false},
		// Other folders that are not read have no such rule.
		{"**", "vendor", false},
		{"**", "packages/ui/target", false},
		{"packages/**", "packages/ui/venv", false},
		{"**/ui", "tools", false},
		// "*", "?" and "**" do not match a name that starts with a dot.
		{"**", ".git", true},
		{"**", "packages/.venv", true},
		{"*/*", ".hidden", true},
		{"packages/*", "packages/.next", true},
		{"packages/?i", "packages/.i", true},
		{".hidden/*", ".hidden", false},
		{"packages/.*", "packages/.next", false},
	}
	for _, tt := range tests {
		for _, dir := range []string{".", "web"} {
			member := "packages/ui"
			if other, ok := map[string]string{".hidden/*": ".hidden/ui", "packages/.*": "packages/.ui", "*": "ui"}[tt.pattern]; ok {
				member = other
			}
			files := packageFiles{
				read: func(string) ([]byte, error) { return []byte("{}"), nil },
				list: func(string) packageList {
					return packageList{directories: []string{path.Join(dir, member)}, unread: []string{path.Join(dir, tt.unread)}}
				},
			}
			workspaces, _ := json.Marshal([]string{tt.pattern})
			found, ok := yarnWorkspaces(dir, workspaces, files)
			if ok != tt.want || ok && !slices.Equal(found, []string{path.Join(dir, member)}) {
				t.Errorf("%q without %q in %q: found %v, complete %v, want %v", tt.pattern, tt.unread, dir, found, ok, tt.want)
			}
		}
	}

	// A pattern that ends at a folder that is not read needs a package.json there.
	files := packageFiles{
		read: func(dir string) ([]byte, error) {
			if dir == "node_modules" {
				return nil, fs.ErrNotExist
			}
			return nil, fs.ErrPermission
		},
		list: func(string) packageList {
			return packageList{directories: []string{"ui"}, unread: []string{"node_modules", "locked"}}
		},
	}
	if _, ok := yarnWorkspaces(".", json.RawMessage(`["*"]`), files); ok {
		t.Error("a folder that cannot be read could be a member")
	}
	files.list = func(string) packageList {
		return packageList{directories: []string{"ui"}, unread: []string{"node_modules"}}
	}
	if found, ok := yarnWorkspaces(".", json.RawMessage(`["*"]`), files); !ok || !slices.Equal(found, []string{"ui"}) {
		t.Errorf("node_modules without a package.json is no member: found %v, complete %v", found, ok)
	}
}

// A crafted package.json could keep a run busy with its patterns.
func TestYarnWorkspacesWithManyPatterns(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name  string
		count int
		want  bool
	}{{"ui", 2_000, true}, {"packages/with-a-longer-name-than-most", 500, true}, {"ui", 10_000, false}, {strings.Repeat("a", 250), 300, false}} {
		workspaces, _ := json.Marshal(slices.Repeat([]string{tt.name}, tt.count))
		reads := 0
		files := packageFiles{
			read: func(string) ([]byte, error) { reads++; return nil, fs.ErrNotExist },
			list: func(string) packageList {
				return packageList{directories: slices.Repeat([]string{tt.name}, tt.count), unread: []string{tt.name}}
			},
		}
		found, ok := yarnWorkspaces(".", workspaces, files)
		if ok != tt.want || tt.want && (len(found) != tt.count || reads != 1) {
			t.Errorf("%d patterns: found %d members after %d reads, complete = %v", tt.count, len(found), reads, ok)
		}
	}
}

// A walk that stops early could have missed the member that needs left to run.
func TestYarnScopesAfterAFailedWalk(t *testing.T) {
	t.Parallel()
	for _, failed := range []bool{false, true} {
		files := packageFiles{
			read: func(dir string) ([]byte, error) {
				switch dir {
				case ".":
					return []byte(`{"workspaces":["packages/*"],` + yarnLostManifest), nil
				case "packages/ui":
					return []byte(`{"dependencies":{"left":"^1.0.0"}}`), nil
				}
				return []byte(`{}`), nil
			},
			list: func(string) packageList {
				if failed { // before it came to packages/ui
					return packageList{directories: []string{"packages/api"}, failed: true}
				}
				return packageList{directories: []string{"packages/api", "packages/ui"}}
			},
		}
		components, err := yarnLock(files)("yarn.lock", []byte(yarnLostLock))
		if err != nil {
			t.Fatal(err)
		}
		want := yarnFound
		if failed {
			want = yarnLost
		}
		if got := scoped(components); got != want {
			t.Errorf("failed %v: got %s, want %s", failed, got, want)
		}
	}
}

// yarnLongKey is a key of more than 1024 characters, which later versions of
// Yarn write as `? key` with a line of only ":" after it. The request that
// the tests follow is the last one.
func yarnLongKey(name, prefix string) string {
	var specifiers []string
	for i := range 120 {
		specifiers = append(specifiers, name+"@"+prefix+"^1.0."+strconv.Itoa(i))
	}
	return strings.Join(append(specifiers, name+"@"+prefix+"^1.0.0"), ", ")
}

func TestYarnExplicitKeys(t *testing.T) {
	t.Parallel()
	berry := yarnLongKey("left", "npm:")
	classic := yarnLongKey("left", "")
	if len(berry) <= 1024 || len(classic) <= 1024 {
		t.Fatal("the keys are too short for the test")
	}
	tests := []struct {
		name string
		lock string
	}{
		{
			"later versions",
			"__metadata:\n  version: 8\n\n\"app@workspace:.\":\n  version: 0.0.0-use.local\n  resolution: \"app@workspace:.\"\n\n" +
				"? \"" + berry + "\"\n:\n  version: 1.0.0\n  resolution: \"left@npm:1.0.0\"\n  dependencies:\n    pad: \"npm:^2.0.0\"\n\n" +
				"\"lint@npm:^6.0.0\":\n  version: 6.0.0\n  resolution: \"lint@npm:6.0.0\"\n\n" +
				"\"pad@npm:^2.0.0\":\n  version: 2.0.0\n  resolution: \"pad@npm:2.0.0\"\n\n" +
				"\"tool@npm:^3.0.0\":\n  version: 3.0.0\n  resolution: \"tool@npm:3.0.0\"\n  dependencies:\n    lint: \"npm:^6.0.0\"\n",
		},
		{
			"classic, without quotes and with Windows line ends",
			"# yarn lockfile v1\r\n\r\n? " + classic + "\r\n:\r\n  version \"1.0.0\"\r\n  dependencies:\r\n    pad \"^2.0.0\"\r\n\r\n" +
				"lint@^6.0.0:\r\n  version \"6.0.0\"\r\n\r\npad@^2.0.0:\r\n  version \"2.0.0\"\r\n\r\n" +
				"tool@^3.0.0:\r\n  version \"3.0.0\"\r\n  dependencies:\r\n    lint \"^6.0.0\"\r\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			writeFile(t, dir, "yarn.lock", tt.lock)
			writeFile(t, dir, "package.json", `{"name":"app","dependencies":{"left":"^1.0.0"},"devDependencies":{"tool":"^3.0.0"}}`)
			result, err := Project(dir, Options{})
			if err != nil || len(result.Problems) > 0 {
				t.Fatal(err, result.Problems)
			}
			if got, want := scoped(result.Components), "left@1.0.0 lint@6.0.0(dev) pad@2.0.0 tool@3.0.0(dev)"; got != want {
				t.Errorf("got  %s\nwant %s", got, want)
			}
			components, err := yarnLock(packageFilesIn(emptyProject(t), nil))("yarn.lock", []byte(tt.lock))
			if err != nil {
				t.Fatal(err)
			}
			if got, want := scoped(components), "left@1.0.0(?) lint@6.0.0(?) pad@2.0.0(?) tool@3.0.0(?)"; got != want {
				t.Errorf("without package.json: got %s, want %s", got, want)
			}
		})
	}
}

// A line that is not understood must fail the whole file. Reading on could give
// the fields below it to another entry, or miss the version that Yarn installs.
func TestYarnLockRejectsUnknownLines(t *testing.T) {
	t.Parallel()
	const before, after = "left@^1.0.0:\n  version \"1.0.0\"\n\n", "  version \"2.0.0\"\n"
	tests := []struct {
		name  string
		lines string
		want  string
	}{
		{"a lone colon", ":\n", "line 4:"},
		{"a colon with a value", ": pad@^2.0.0:\n", "line 4:"},
		{"a header without a colon", "pad@^2.0.0\n", "line 4:"},
		{"a header with a value", "pad@^2.0.0: 2.0.0\n", "line 4:"},
		{"a header without a range or a version", "pad:\n\npad@^2.0.0:\n", "line 4:"},
		{"a field that lost its entry", "dependencies:\n    pad \"^2.0.0\"\n\npad@^2.0.0:\n", "line 4:"},
		{"a header that is no name", "pad (2):\n", "line 4:"},
		{"an empty request", "pad@^2.0.0, :\n", "line 4:"},
		{"a document marker", "---\n", "line 4:"},
		{"a line that starts with a tab", "\tpad@^2.0.0:\n", "line 4:"},
		{"a conflict marker", "<<<<<<< HEAD\npad@^2.0.0:\n", "line 4:"},
		{"an explicit key without its colon", "? pad@^2.0.0\n", "line 5:"},
		{"an explicit key before a blank line", "? pad@^2.0.0\n\n:\n", "line 5:"},
		{"an explicit key before a comment", "? pad@^2.0.0\n# comment\n:\n", "line 5:"},
		{"an explicit key with an indented colon", "? pad@^2.0.0\n  :\n", "line 5:"},
		{"an explicit key with a value", "? pad@^2.0.0\n: 2.0.0\n", "line 5:"},
		{"an explicit key that is empty", "? \n:\n", "line 5:"},
		{"an explicit key without a range or a version", "? pad\n:\n\npad@^2.0.0:\n", "line 5:"},
		{"a question mark alone", "?\n:\n", "line 4:"},
		{"an explicit key in a header", "? pad@^2.0.0:\n", "line 5:"},
		// Yarn reads all of these.
		{"a version in quotes", "pad@^2.0.0:\n  \"version\" \"2.0.0\"\n\nlast@^2.0.0:\n", "line 5:"},
		{"a version that is deeper", "\"pad@npm:^2.0.0\":\n    version: 2.0.0\n\nlast@^2.0.0:\n", "line 4:"},
		{"a second version", "pad@^2.0.0:\n  version \"9.0.0\"\n", "line 6:"},
		{"a version behind another value", "pad@^2.0.0:\n  integrity sha512-a version \"9.0.0\"\n", "line 5:"},
		{"a version behind a value in quotes", "pad@^2.0.0:\n  integrity \"sha512-a\" version v9.0.0\n", "line 5:"},
		{"a version behind a value with a colon", "pad@^2.0.0:\n  integrity: sha512-a version: v9.0.0\n", "line 5:"},
		{"two names for one value", "pad@^2.0.0:\n  integrity, version \"9.0.0\"\n", "line 5:"},
		{"a value on the next line", "pad@^2.0.0:\n  resolution: >-\n    other@npm:9.0.0\n", "line 5:"},
		{"a value from another place", "pad@^2.0.0:\n  resolution: *other\n", "line 5:"},
		{"an escape that does not exist", "pad@^2.0.0:\n  resolved \"\\q\"\n", "line 5:"},
		{"a name with an escape", "\"p\\u0061d@^2.0.0\":\n", "line 4:"},
	}
	parse := yarnLock(packageFilesIn(emptyProject(t), nil))
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			components, err := parse("yarn.lock", []byte(before+tt.lines+after))
			if err == nil || !strings.Contains(err.Error(), tt.want) || !strings.Contains(err.Error(), "not a yarn.lock line we understand") {
				t.Errorf("error = %v, want one for %s", err, tt.want)
			}
			if len(components) != 0 {
				t.Errorf("components = %v", components)
			}
		})
	}
	t.Run("the file ends after an explicit key", func(t *testing.T) {
		t.Parallel()
		if components, err := parse("yarn.lock", []byte(before+"? pad@^2.0.0")); err == nil || len(components) != 0 {
			t.Errorf("components = %v, error = %v", components, err)
		}
	})
	t.Run("what is understood still parses", func(t *testing.T) {
		t.Parallel()
		lock := "# yarn lockfile v1\r\n\r\n" + before + "pad@^2.0.0: \n" + after +
			"? \"tool@^3.0.0\" \n: \n  # comment\n  \n  version \"3\\u002e0.0\"\n  resolved \"file:..\\\\tool.tgz\"\n" +
			"\"draft@https://example.test/draft.git\":\n  version \"\"\n"
		components, err := parse("yarn.lock", []byte(lock))
		if err != nil {
			t.Fatal(err)
		}
		if got, want := scoped(components), "left@1.0.0(?) pad@2.0.0(?) tool@3.0.0(?)"; got != want {
			t.Errorf("got %s, want %s", got, want)
		}
	})
}

// A key can be an address without a name. It must not become the name, because
// that is sent to the sources, and an address can hold a password.
func TestYarnKeysThatAreOnlyAnAddress(t *testing.T) {
	t.Parallel()
	const registry = "https://registry.yarnpkg.com/left/-/left-1.0.0.tgz"
	tests := []struct{ name, key, resolved, want string }{
		{"with a password", "https://user:secret@example.test/own-1.0.0.tgz", "https://user:secret@example.test/own-1.0.0.tgz#ab", "~:02"},
		{"with a comma in it", "https://user:se,cret@example.test/own-1.0.0.tgz", "https://user:se,cret@example.test/own-1.0.0.tgz#ab", "~:02"},
		{"without one", "git+ssh://example.test/own.git", "git+ssh://example.test/own.git#ab", "~:02"},
		{"in the form of SSH", "git@example.test:acme/own.git", "git+ssh://git@example.test/acme/own.git#ab", "~:02"},
		{"behind a name", "own@git@example.test:acme/own-2.0.0.tgz", "git+ssh://git@example.test/acme/own.git#ab", "own@1.0.0:02"},
		{"at the registry", registry, registry + "#ab", "left@1.0.0:02"},
		{"next to a name", "https://example.test/x.tgz\", \"zod@https://example.test/x.tgz", "https://example.test/x.tgz#ab", "zod@1.0.0:02"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			result := readOne(t, "yarn.lock", "\""+tt.key+"\":\n  version \"1.0.0\"\n  resolved \""+tt.resolved+"\"\n")
			if got := strings.Join(describe(result.Components), " "); got != tt.want || len(result.Problems) != 0 {
				t.Errorf("got %q, want %q, problems = %q", got, tt.want, result.Problems)
			}
			if notices := len(result.Notices); (notices == 1) != strings.HasPrefix(tt.want, "~") {
				t.Errorf("notices = %+v", result.Notices)
			}
		})
	}
}

func TestYarnKeysThatAreOnlyAnAddressAreCounted(t *testing.T) {
	t.Parallel()
	const entry = "\"git+ssh://example.test/own.git\":\n  version \"1.0.0\"\n  resolved \"git+ssh://example.test/own.git#ab\"\n\n"
	result := readOne(t, "yarn.lock", entry+strings.ReplaceAll(entry, "own", "other"))
	const want = "yarn.lock leaves 2 without an exact version, so they were not checked."
	if len(result.Notices) != 1 || result.Notices[0].Detail != want {
		t.Errorf("notices = %+v", result.Notices)
	}
}

// The first versions of Yarn wrote no range after `yarn add tool`.
func TestYarnLockWithoutRanges(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeFile(t, dir, "package.json", `{"dependencies":{"left":"","@s/right":"^2.0.0"},"devDependencies":{"tool":"^3.0.0"}}`)
	writeFile(t, dir, "yarn.lock", "\"@s/right\":\n  version \"2.0.0\"\n\nleft:\n  version \"1.0.0\"\n\ntool, tool@^3.0.0:\n  version \"3.0.0\"\n")
	result, err := Project(dir, Options{})
	if err != nil || len(result.Problems) != 0 {
		t.Fatalf("problems = %q, error = %v", result.Problems, err)
	}
	if got, want := scoped(result.Components), "@s/right@2.0.0 left@1.0.0 tool@3.0.0(dev)"; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}

func TestProjectReportsAYarnLockItCannotRead(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeFile(t, dir, "package.json", `{"dependencies":{"left":"^1.0.0"}}`)
	writeFile(t, dir, "yarn.lock", "left@^1.0.0:\n  version \"1.0.0\"\n\n:\n  version \"2.0.0\"\n")
	result, err := Project(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Problems) != 1 || !strings.HasPrefix(result.Problems[0], "yarn.lock: line 4:") || len(result.Components) != 0 {
		t.Errorf("problems = %v, components = %v", result.Problems, result.Components)
	}
}

// FuzzYarnScopes gives a yarn.lock the same package.json for the project and
// for a workspace member, so the fuzzer reaches the code that follows them.
func FuzzYarnScopes(f *testing.F) {
	f.Add(yarnClassicLock, `{"name":"app","workspaces":["packages/*"],"dependencies":{"left":"^1.0.0"},"devDependencies":{"tool":"^3.0.0"}}`)
	f.Add(yarnBerryLock, `{"name":"app","dependencies":{"left":"^1.0.0"},"devDependencies":{"tool":"^3.0.0"}}`)
	f.Add("\"a@workspace:.\":\n  resolution: \"a@workspace:.\"\n\n\"b@npm:^1, b@patch:b@npm%3A^1#x\":\n  version: 1.0.0\n  resolution: \"b@npm:1.0.0\"\n  dependencies:\n    b: \"npm:^1\"\n    \"@s/c\": ^2\n",
		`{"name":"a","workspaces":{"packages":["!x","**"]},"optionalDependencies":{"b":"^1"}}`)
	f.Add("a@^1:\n  version \"1.0.0\"\n", `{"workspaces":["**/b","a/*","*/**",".x","!x","a/{b,c}"],"devDependencies":{"a":"^1"}}`)
	f.Add("__metadata:\n  version: 8\n\n\"a@workspace:.\":\n  resolution: \"a@workspace:.\"\n\n? \""+yarnLongKey("b", "npm:")+"\"\n:\n  version: 1.0.0\n  resolution: \"b@npm:1.0.0\"\n",
		`{"name":"a","dependencies":{"b":"^1.0.0"}}`)
	f.Add("? a@^1, a@^2\n:\n  version \"1.0.0\"\n", `{"devDependencies":{"a":"^2"}}`)
	f.Add("a@^1:\n  version \"1.0.0\"\n:\n  version \"2.0.0\"\n", `{"dependencies":{"a":"^1"}}`)
	f.Add("a@^1:\n  version \"1.0.0\"\n? b@^2\n\n:\n", `{"dependencies":{"a":"^1"}}`)
	f.Add("a@^1:\n  version \"1.0.0\"\nunknown\n  version \"2.0.0\"\n", `{"dependencies":{"a":"^1"}}`)
	f.Add("a@^1\n  version \"1.0.0\"\n", `{"dependencies":{"a":"^1"}}`)
	f.Fuzz(func(_ *testing.T, lock, manifest string) {
		files := packageFiles{
			read: func(string) ([]byte, error) { return []byte(manifest), nil },
			list: func(string) packageList {
				return packageList{directories: []string{"packages/ui", "a/b", ".x"}, unread: []string{"node_modules", "a/vendor", ".git"}}
			},
		}
		_, _ = yarnLock(files)("yarn.lock", []byte(lock))
		_, _ = yarnLock(files)("web/yarn.lock", []byte(lock))
	})
}
