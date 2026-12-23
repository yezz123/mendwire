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
		case model.ScopeDevelopment:
			text += "(dev)"
		case "":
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
			"pnpm, a dependency is missing", "pnpm-lock.yaml", strings.Replace(pnpmLock9, "alias: shared@1.0.0", "gone: 1.0.0", 1), nil,
			"@s/color@1.0.0(?) chai@5.0.0(?) next@16.0.1(?) react@19.0.0(?) real@1.0.0(?) shared@1.0.0(?) vitest@3.0.0(?)",
		},
		{"pnpm 8", "pnpm-lock.yaml", "dependencies:\n  a: {specifier: ^1.0.0, version: 1.0.0}\npackages:\n  /a@1.0.0:\n    dev: false\n  /b@1.0.0:\n    dev: true\n  /c@1.0.0: {}\n", nil, "a@1.0.0 b@1.0.0(dev) c@1.0.0(?)"},
		{"pnpm 7", "pnpm-lock.yaml", "importers:\n  .:\n    dependencies:\n      a: 1.0.0\npackages:\n  /a/1.0.0:\n    dev: false\n", nil, "a@1.0.0"},
		{"bun", "bun.lock", bunLockText, nil, "@v/run@3.0.0(dev) color@1.0.0(dev) color@2.0.0 deep@1.0.0(dev) next@16.0.1 shared@1.0.0 vitest@3.0.0(dev)"},
		{"bun, all in production", "bun.lock", bunLockText, []string{"devDependencies"}, "@v/run@3.0.0 color@1.0.0 color@2.0.0 deep@1.0.0 next@16.0.1 shared@1.0.0 vitest@3.0.0"},
		{
			"bun, a dependency is missing", "bun.lock", strings.Replace(bunLockText, `{"shared": "1.0.0"}`, `{"gone": "1.0.0"}`, 1), nil,
			"@v/run@3.0.0(?) color@1.0.0(?) color@2.0.0(?) deep@1.0.0(?) next@16.0.1(?) shared@1.0.0(?) vitest@3.0.0(?)",
		},
		{"yarn does not tell", "yarn.lock", "a@^1.0.0:\n  version \"1.0.0\"\n", nil, "a@1.0.0(?)"},
		{"uv", "uv.lock", uvLockText, nil, "celery@5.0(dev) pytest@8.0(dev) web@1.0"},
		{"uv, one group in production", "uv.lock", uvLockText, []string{"worker-jobs"}, "celery@5.0 pytest@8.0(dev) web@1.0"},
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
