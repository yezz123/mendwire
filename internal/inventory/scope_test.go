package inventory

import (
	"fmt"
	goruntime "runtime" // the package has a function of that name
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
		{
			"pnpm, packages from an address", "pnpm-lock.yaml",
			"importers:\n  .:\n    dependencies:\n      a: {version: https://example.test/a.tgz}\n    devDependencies:\n      b: {version: https://example.test/b.tgz(a@1.0.0)}\n" +
				"packages:\n  a@https://example.test/a.tgz: {version: 1.0.0}\n  b@https://example.test/b.tgz: {version: 1.0.0}\n" +
				"snapshots:\n  a@https://example.test/a.tgz: {}\n  b@https://example.test/b.tgz(a@1.0.0): {}\n",
			nil, "a@1.0.0 b@1.0.0(dev)",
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
			"bun, a key that no real package has", "bun.lock", strings.ReplaceAll(bunLockText, "@app/ui", "@app/"+strings.Repeat("ui", 1000)), nil,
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

func TestBunParent(t *testing.T) {
	t.Parallel()
	for key, want := range map[string]string{"a": "", "@s/a": "", "a/b": "a", "a/@s/b": "a", "@s/a/b": "@s/a", "@s/a/@t/b": "@s/a"} {
		if got := bunParent(key); got != want {
			t.Errorf("bunParent(%q) = %q, want %q", key, got, want)
		}
	}
}

// In a hostile lockfile thousands of packages can each need all of them.
func TestReachWaitsForEachPackageOnce(t *testing.T) {
	packages := make([]int, 2000)
	for i := range packages {
		packages[i] = i
	}
	var reached map[int]bool
	var complete bool
	used := allocated(func() {
		reached, complete = graph[int]{func(int) ([]int, bool) { return packages, true }}.reach(packages[:1])
	})
	if len(reached) != len(packages) || !complete {
		t.Errorf("reached %d of %d packages, complete = %v", len(reached), len(packages), complete)
	}
	if used > 1<<20 {
		t.Errorf("%d packages took %d bytes", len(packages), used)
	}
}

// Many packages in uv.lock can share one name, and many dependencies can ask for
// it. A step for each pair of them would fill the memory.
func TestManyPackagesOfOneNameInUvLock(t *testing.T) {
	const count = 1000
	lock := "[[package]]\nname = \"app\"\nsource = { virtual = \".\" }\ndependencies = [" +
		strings.Repeat("{ name = \"lib\", extra = [\"web\"] },", count) + "]\n" +
		strings.Repeat("[[package]]\nname = \"lib\"\nversion = \"1.0.0\"\n[package.optional-dependencies]\nweb = [{ name = \"base\" }]\n", count) +
		"[[package]]\nname = \"base\"\nversion = \"2.0.0\"\n"
	var components []model.Component
	var err error
	used := allocated(func() { components, err = uvLock(nil)("uv.lock", []byte(lock)) })
	if err != nil || len(components) != count+1 {
		t.Fatalf("got %d components, error = %v", len(components), err)
	}
	if last := components[count]; last.Name != "base" || last.Scope != model.ScopeRuntime {
		t.Errorf("got %+v, want base for production", last)
	}
	if used > 1<<27 {
		t.Errorf("%d bytes of a lockfile took %d", len(lock), used)
	}
}

// Many packages in yarn.lock can share one name too, and need each other. A step
// for each pair of them would fill the memory.
func TestManyPackagesOfOneNameInYarnLock(t *testing.T) {
	t.Parallel()
	const count = 1000
	for name, needs := range map[string]string{
		"a request that all answer": "  dependencies:\n    base \"2\"\n" + strings.Repeat("    lib \"1\"\n", 10),
		"a request that none does":  "  dependencies:\n    base \"2\"\n" + strings.Repeat("    lib \"9\"\n", 10),
		"packages of the user":      "  dependencies:\n    base \"2\"\n  peerDependencies:\n" + strings.Repeat("    lib \"1\"\n", 10),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir, lock := t.TempDir(), strings.Repeat("lib@1:\n  version \"1.0.0\"\n"+needs+"\n", count)+"base@2:\n  version \"2.0.0\"\n"
			writeFile(t, dir, "package.json", `{"dependencies":{"lib":"1"}}`)
			writeFile(t, dir, "yarn.lock", lock)
			result, err := Project(dir, Options{})
			if got := scoped(result.Components); err != nil || got != "base@2.0.0 lib@1.0.0" {
				t.Errorf("got %s, want both for production, error = %v", got, err)
			}
			entries, err := yarnEntries("yarn.lock", lock)
			if err != nil {
				t.Fatal(err)
			}
			index, steps := newYarnIndex(entries, nil), 0
			for _, node := range index.entries {
				next, _ := index.next(node)
				steps += len(next)
			}
			if steps > 20*count {
				t.Errorf("%d entries lead to %d others", count, steps)
			}
		})
	}
}

// Many entries can name one folder, and its package.json can be large.
func TestManyNamesOfOneFolderInYarnLock(t *testing.T) {
	t.Parallel()
	entries := []yarnEntry{{workspace: "."}, {workspace: "web"}, {workspace: "."}, {workspace: "web"}}
	reads := 0
	files := packageFiles{read: func(string) ([]byte, error) { reads++; return []byte(`{"name":"app"}`), nil }}
	if members, ok := yarnMembers(".", entries, files); !ok || len(members) != 2 || reads != 2 {
		t.Errorf("read %d files for %d members, complete = %v", reads, len(members), ok)
	}
}

// Links can lead thousands of folders to one large package.json.
func TestTheMembersOfAYarnLockShareALimit(t *testing.T) {
	t.Parallel()
	data := []byte(`{"name":"` + strings.Repeat("a", maxFileSize/8) + `"}`)
	reads := 0
	files := packageFiles{read: func(string) ([]byte, error) { reads++; return data, nil }}
	var entries []yarnEntry
	for i := range 20 {
		entries = append(entries, yarnEntry{workspace: fmt.Sprint("folder", i)})
	}
	if members, ok := yarnMembers(".", entries[:7], files); !ok || len(members) != 7 {
		t.Errorf("got %d members of 7, complete = %v", len(members), ok)
	}
	reads = 0
	if _, ok := yarnMembers(".", entries, files); ok || reads != 8 {
		t.Errorf("read %d files, complete = %v", reads, ok)
	}
}

// allocated returns how many bytes a function takes in all. A test that uses it
// does not run next to others.
func allocated(do func()) uint64 {
	var before, after goruntime.MemStats
	goruntime.ReadMemStats(&before)
	do()
	goruntime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// A workspace can have thousands of members. This test counts how often names
// are cleaned, so it does not run next to others.
func TestWorkspaceMembersAreCleanedOnce(t *testing.T) {
	const count = 200
	var packages []uvPackage
	var members []string
	for i := range count {
		packages = append(packages, uvPackage{Name: fmt.Sprintf("member-%d", i)})
		members = append(members, fmt.Sprintf("Member_%d", i))
	}
	var roots []int
	if made := testing.AllocsPerRun(1, func() { roots = uvRoots(packages, members) }); made > 20*count {
		t.Errorf("%d members took %.0f pieces of memory", count, made)
	}
	if len(roots) != count {
		t.Errorf("got %d of %d members", len(roots), count)
	}
}
