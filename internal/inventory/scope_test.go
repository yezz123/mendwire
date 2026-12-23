package inventory

import (
	"slices"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/model"
)

// scoped lists the components as name@version, with "(dev)" for development
// and "(?)" when the scope is unknown.
func scoped(components []model.Component) string {
	var out []string
	for _, component := range components {
		text := component.String()
		switch component.Scope {
		case model.ScopeRuntime:
		case model.ScopeDevelopment:
			text += "(dev)"
		default:
			text += "(?)"
		}
		out = append(out, text)
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

const (
	npmLock = `{"lockfileVersion":3,"packages":{
		"":{"dependencies":{"next":"16.0.1"},"devDependencies":{"vitest":"3.0.0"}},
		"node_modules/next":{"version":"16.0.1"},
		"node_modules/vitest":{"version":"3.0.0","dev":true},
		"node_modules/fsevents":{"version":"2.3.3","devOptional":true},
		"node_modules/vitest/node_modules/next":{"version":"16.0.1","dev":true}}}`
	pnpmLock9 = `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      next: {specifier: ^16.0.0, version: 16.0.1(react@19.0.0)}
      ui: {specifier: 'workspace:*', version: link:packages/ui}
    devDependencies:
      vitest: {specifier: ^3.0.0, version: 3.0.0}
      old: {specifier: 'npm:real@^1', version: real@1.0.0}
  packages/ui:
    dependencies:
      '@s/color': {specifier: ^1.0.0, version: 1.0.0}
packages:
  next@16.0.1: {resolution: {integrity: x}}
  react@19.0.0: {resolution: {integrity: x}}
  '@s/color@1.0.0': {resolution: {integrity: x}}
  vitest@3.0.0: {resolution: {integrity: x}}
  real@1.0.0: {resolution: {integrity: x}}
  chai@5.0.0: {resolution: {integrity: x}}
  shared@1.0.0: {resolution: {integrity: x}}
snapshots:
  next@16.0.1(react@19.0.0):
    dependencies: {react: 19.0.0, alias: shared@1.0.0}
  react@19.0.0: {}
  '@s/color@1.0.0': {}
  vitest@3.0.0:
    dependencies: {chai: 5.0.0, shared: 1.0.0}
  real@1.0.0: {}
  chai@5.0.0: {}
  shared@1.0.0: {}
`
	// pnpmOwn is the document that newer versions write before the project.
	pnpmOwn = `---
lockfileVersion: '9.0'
importers:
  .:
    configDependencies: {}
    packageManagerDependencies:
      pnpm: {specifier: 12.30.1, version: 12.30.1}
packages:
  pnpm@12.30.1: {resolution: {integrity: x}}
  '@pnpm/exe@12.30.1': {resolution: {integrity: x}}
  chai@5.0.0: {resolution: {integrity: x}}
snapshots:
  pnpm@12.30.1:
    optionalDependencies: {'@pnpm/exe': 12.30.1, chai: 5.0.0}
  '@pnpm/exe@12.30.1': {optional: true}
  chai@5.0.0: {}
---
`
	bunLockText = `{
	"lockfileVersion": 1,
	"workspaces": {
		"": {"name": "app", "dependencies": {"next": "^16.0.0"}, "devDependencies": {"vitest": "^3.0.0"},},
		"packages/ui": {"name": "@app/ui", "dependencies": {"color": "^2.0.0"}, "peerDependencies": {"react": "*"},},
	},
	"packages": {
		"@app/ui": ["@app/ui@workspace:packages/ui"],
		"@app/ui/color": ["color@2.0.0", "", {}, "sha512-x"],
		"color": ["color@1.0.0", "", {}, "sha512-x"],
		"next": ["next@16.0.1", "", {"dependencies": {"shared": "1.0.0"}, "peerDependencies": {"sass": "*"}, "optionalPeers": ["sass"]}, "sha512-x"],
		"shared": ["shared@1.0.0", "", {}, "sha512-x"],
		"vitest": ["vitest@3.0.0", "", {"dependencies": {"color": "^1.0.0", "shared": "^1.0.0", "@v/run": "3.0.0"}}, "sha512-x"],
		"@v/run": ["@v/run@3.0.0", "", {"dependencies": {"deep": "1.0.0"}}, "sha512-x"],
		"@v/run/deep": ["deep@1.0.0", "", {"dependencies": {"color": "1"}}, "sha512-x"],
	}
}`
	uvLockText = `
[[package]]
name = "app"
source = { editable = "." }
dependencies = [{ name = "web" }]
[package.dev-dependencies]
test = [{ name = "pytest" }]
Worker_jobs = [{ name = "celery" }]
[[package]]
name = "web"
version = "1.0"
[[package]]
name = "pytest"
version = "8.0"
[[package]]
name = "celery"
version = "5.0"
`
	poetryLockText = `
[[package]]
name = "web"
version = "1.0"
groups = ["main", "dev"]
[[package]]
name = "pytest"
version = "8.0"
groups = ["dev", "docs"]
[[package]]
name = "celery"
version = "5.0"
groups = ["worker-jobs"]
[[package]]
name = "old"
version = "1.0"
`
	pipenvLock = `{
		"_meta": {"pipfile-spec": 6},
		"default": {"requests": {"version": "==2.32.5"}, "packaging": {"version": "==25.0"}},
		"develop": {"pytest": {"version": "==8.4.2"}, "packaging": {"version": "==25.0"}, "jinja2": {"version": "==3.1.6"}},
		"docs": {"jinja2": {"version": "==3.1.6"}}}`
	composerLock = `{
		"packages": [{"name": "a/b", "version": "v1.2.0"}],
		"packages-dev": [{"name": "phpunit/phpunit", "version": "12.0.0"}]}`
)

func TestScopes(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, file, text string
		production       []string
		want             string
	}{
		{"npm", "package-lock.json", npmLock, nil, "fsevents@2.3.3 next@16.0.1 vitest@3.0.0(dev)"},
		{"npm, all in production", "package-lock.json", npmLock, []string{"devDependencies"}, "fsevents@2.3.3 next@16.0.1 vitest@3.0.0"},
		{"npm 6", "package-lock.json", `{"lockfileVersion":1,"dependencies":{"a":{"version":"1.0.0","dependencies":{"b":{"version":"2.0.0","dev":true}}}}}`, nil, "a@1.0.0 b@2.0.0(dev)"},
		{"pnpm", "pnpm-lock.yaml", pnpmLock9, nil, "@s/color@1.0.0 chai@5.0.0(dev) next@16.0.1 react@19.0.0 real@1.0.0(dev) shared@1.0.0 vitest@3.0.0(dev)"},
		{"pnpm, all in production", "pnpm-lock.yaml", pnpmLock9, []string{"devDependencies"}, "@s/color@1.0.0 chai@5.0.0 next@16.0.1 react@19.0.0 real@1.0.0 shared@1.0.0 vitest@3.0.0"},
		{
			"pnpm, optional dependencies and two sets of peers", "pnpm-lock.yaml",
			"importers:\n  .:\n    optionalDependencies:\n      tar: {version: 1.0.0}\n    devDependencies:\n      jest: {version: 1.0.0}\n" +
				"packages:\n  tar@1.0.0: {}\n  zlib@1.0.0: {}\n  peer@1.0.0: {}\n  jest@1.0.0: {}\n" +
				"snapshots:\n  tar@1.0.0:\n    optionalDependencies: {zlib: 1.0.0, peer: 1.0.0(tar@1.0.0)}\n  jest@1.0.0:\n    dependencies: {peer: 1.0.0(jest@1.0.0)}\n" +
				"  zlib@1.0.0: {}\n  peer@1.0.0(tar@1.0.0): {}\n  peer@1.0.0(jest@1.0.0): {}\n",
			nil, "jest@1.0.0(dev) peer@1.0.0 tar@1.0.0 zlib@1.0.0",
		},
		{
			"pnpm, a dependency is missing", "pnpm-lock.yaml", strings.Replace(pnpmLock9, "alias: shared@1.0.0", "gone: 1.0.0", 1), nil,
			"@s/color@1.0.0(?) chai@5.0.0(?) next@16.0.1(?) react@19.0.0(?) real@1.0.0(?) shared@1.0.0(?) vitest@3.0.0(?)",
		},
		{
			"pnpm, all in production, a tool lacks a dependency", "pnpm-lock.yaml", strings.Replace(pnpmLock9, "{chai: 5.0.0, shared: 1.0.0}", "{chai: 5.0.0, gone: 1.0.0}", 1),
			[]string{"devDependencies"},
			"@s/color@1.0.0 chai@5.0.0 next@16.0.1 react@19.0.0 real@1.0.0 shared@1.0.0 vitest@3.0.0",
		},
		{
			"pnpm, two documents", "pnpm-lock.yaml", pnpmOwn + pnpmLock9, nil, // chai is in both, so it is not known as development
			"@pnpm/exe@12.30.1(?) @s/color@1.0.0 chai@5.0.0(?) next@16.0.1 pnpm@12.30.1(?) react@19.0.0 real@1.0.0(dev) shared@1.0.0 vitest@3.0.0(dev)",
		},
		{
			"pnpm, the second document has no dependencies", "pnpm-lock.yaml", pnpmOwn + "packages:\n  a@1.0.0: {}\n", nil,
			"@pnpm/exe@12.30.1(?) a@1.0.0(?) chai@5.0.0(?) pnpm@12.30.1(?)",
		},
		{"pnpm 8", "pnpm-lock.yaml", "dependencies:\n  a: {specifier: ^1.0.0, version: 1.0.0}\npackages:\n  /a@1.0.0:\n    dev: false\n  /b@1.0.0:\n    dev: true\n  /c@1.0.0: {}\n", nil, "a@1.0.0 b@1.0.0(dev) c@1.0.0(?)"},
		{"pnpm 7", "pnpm-lock.yaml", "importers:\n  .:\n    dependencies:\n      a: 1.0.0\npackages:\n  /a/1.0.0:\n    dev: false\n", nil, "a@1.0.0"},
		{"bun", "bun.lock", bunLockText, nil, "@v/run@3.0.0(dev) color@1.0.0(dev) color@2.0.0 deep@1.0.0(dev) next@16.0.1 shared@1.0.0 vitest@3.0.0(dev)"},
		{"bun, all in production", "bun.lock", bunLockText, []string{"devDependencies"}, "@v/run@3.0.0 color@1.0.0 color@2.0.0 deep@1.0.0 next@16.0.1 shared@1.0.0 vitest@3.0.0"},
		{
			"bun, a dependency is missing", "bun.lock", strings.Replace(bunLockText, `{"shared": "1.0.0"}`, `{"gone": "1.0.0"}`, 1), nil,
			"@v/run@3.0.0(?) color@1.0.0(?) color@2.0.0(?) deep@1.0.0(?) next@16.0.1(?) shared@1.0.0(?) vitest@3.0.0(?)",
		},
		{
			"bun, all in production, a tool lacks a dependency", "bun.lock", strings.Replace(bunLockText, `"shared": "^1.0.0", "@v/run"`, `"gone": "^1.0.0", "@v/run"`, 1),
			[]string{"devDependencies"},
			"@v/run@3.0.0 color@1.0.0 color@2.0.0 deep@1.0.0 next@16.0.1 shared@1.0.0 vitest@3.0.0",
		},
		{"yarn without a package.json", "yarn.lock", "a@^1.0.0:\n  version \"1.0.0\"\n", nil, "a@1.0.0(?)"},
		{"uv", "uv.lock", uvLockText, nil, "celery@5.0(dev) pytest@8.0(dev) web@1.0"},
		{"uv, one group in production", "uv.lock", uvLockText, []string{"worker-jobs"}, "celery@5.0 pytest@8.0(dev) web@1.0"},
		{"poetry", "poetry.lock", poetryLockText, nil, "celery@5.0(dev) old@1.0(?) pytest@8.0(dev) web@1.0"}, // version 1 wrote no groups
		{"poetry, one group in production", "poetry.lock", poetryLockText, []string{"Worker_jobs"}, "celery@5.0 old@1.0(?) pytest@8.0(dev) web@1.0"},
		{"pdm, which lists extras among the groups", "pdm.lock", poetryLockText, nil, "celery@5.0(?) old@1.0(?) pytest@8.0(?) web@1.0(?)"},
		{"pipenv", "Pipfile.lock", pipenvLock, nil, "jinja2@3.1.6(?) packaging@25.0 pytest@8.4.2(dev) requests@2.32.5"}, // docs can be for anything
		{"pipenv, all in production", "Pipfile.lock", pipenvLock, []string{"dev-packages"}, "jinja2@3.1.6 packaging@25.0 pytest@8.4.2 requests@2.32.5"},
		{"composer", "composer.lock", composerLock, nil, "a/b@1.2.0 phpunit/phpunit@12.0.0(dev)"},
		{"composer, all in production", "composer.lock", composerLock, []string{"require-dev"}, "a/b@1.2.0 phpunit/phpunit@12.0.0"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			writeFile(t, dir, tt.file, tt.text)
			result, err := Project(dir, Options{Production: tt.production})
			if err != nil || len(result.Problems) > 0 {
				t.Fatalf("%v, problems %v", err, result.Problems)
			}
			if got := scoped(result.Components); got != tt.want {
				t.Errorf("got  %s\nwant %s", got, tt.want)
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

func TestBunParent(t *testing.T) {
	t.Parallel()
	for key, want := range map[string]string{"a": "", "@s/a": "", "a/b": "a", "a/@s/b": "a", "@s/a/b": "@s/a", "@s/a/@t/b": "@s/a"} {
		if got := bunParent(key); got != want {
			t.Errorf("bunParent(%q) = %q, want %q", key, got, want)
		}
	}
}
