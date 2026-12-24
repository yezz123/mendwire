package fix

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/model"
)

const (
	quietNPM  = " --package-lock-only --ignore-scripts --no-audit --no-fund"
	goWorkEnv = "GOFLAGS=-mod=mod GOTOOLCHAIN=auto "
	goEnv     = goWorkEnv + "GOWORK=off "
	npmLock   = `{"packages":{"node_modules/ui":{"version":"1.0.0"}}}`
	pnpmLock  = "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      ui: {specifier: 1.0.0, version: 1.0.0}\npackages:\n  ui@1.0.0: {}\n"
	tomlLock  = "[[package]]\nname = \"ui\"\nversion = \"1.0.0\"\n"
	cargoLock = tomlLock + "source = \"registry+https://crates.example.com\"\n"
	goMod     = "module example.com/app\n\ngo 1.0\n\nrequire example.com/ui v1.0.0\n"
	gemLock   = "GEM\n  remote: https://gems.example.com/\n  specs:\n    ui (1.0.0)\n"
	phpLock   = `{"packages":[{"name":"acme/ui","version":"1.0.0"}]}`
)

var everyProgram = []string{"npm", "pnpm", "uv", "poetry", "pdm", "go", "cargo", "bundle", "composer"}

// pnpmWorkspace is a lockfile for one project for each version that it asks for.
func pnpmWorkspace(versions ...string) string {
	var projects, packages strings.Builder
	for i, version := range versions {
		fmt.Fprintf(&projects, "  web%d:\n    devDependencies:\n      ui: {specifier: ^%s, version: %s(react@19.0.0)}\n", i, version, version)
		fmt.Fprintf(&packages, "  ui@%s: {}\n", version)
	}
	return "lockfileVersion: '9.0'\nimporters:\n" + projects.String() + "packages:\n" + packages.String()
}

// asTyped shows a command with its variables, as a person would type it.
func asTyped(command execx.Command) string {
	return strings.Join(append(slices.Clone(command.Env), command.String()), " ")
}

// The commands are a promise: they change lockfiles and manifests, and they run
// no code of a package.
func TestCommands(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, file, text string
		more             map[string]string // other files next to the lockfile
		attempts         []string          // the commands of each one, gentlest first
		finish           []string          // after an update that worked
	}{
		{"npm, used by another package", "package-lock.json", npmLock, map[string]string{"package.json": `{"dependencies":{"other":"^1.0.0"}}`}, []string{
			"npm update ui" + quietNPM,
		}, nil},
		{"npm, a range", "package-lock.json", npmLock, map[string]string{"package.json": `{"dependencies":{"ui":"^1.0.0"}}`}, []string{
			"npm update ui" + quietNPM,
			"npm install ui@1.1.0" + quietNPM,
		}, nil},
		{"npm, an exact version", "npm-shrinkwrap.json", npmLock, map[string]string{"package.json": `{"devDependencies":{"ui":"1.0.0"}}`}, []string{
			"npm update ui" + quietNPM,
			"npm install ui@1.1.0" + quietNPM + " --save-exact",
		}, nil},
		{"npm, a tilde range", "package-lock.json", npmLock, map[string]string{"package.json": `{"optionalDependencies":{"ui":"~1.0.0"}}`}, []string{
			"npm update ui" + quietNPM,
			"npm install ui@1.1.0" + quietNPM + " --save-prefix=~",
		}, nil},
		{"npm, a pinned version next to a newer major version", "package-lock.json", `{"packages":{"node_modules/ui":{"version":"1.0.0"},"node_modules/other/node_modules/ui":{"version":"2.0.0"}}}`, map[string]string{
			"package.json": `{"dependencies":{"other":"^1.0.0","ui":"1.0.0"}}`,
		}, []string{
			"npm update ui" + quietNPM,
			"npm install ui@1.1.0" + quietNPM + " --save-exact",
		}, nil},
		{"npm, only another package has the vulnerable version", "package-lock.json", `{"packages":{"node_modules/ui":{"version":"2.0.4"},"node_modules/other/node_modules/ui":{"version":"1.0.0"}}}`, map[string]string{
			"package.json": `{"dependencies":{"other":"^1.0.0","ui":"^2.0.0"}}`,
		}, []string{
			"npm update ui" + quietNPM,
		}, nil},
		{"npm, a lockfile of npm 6", "package-lock.json", `{"dependencies":{"other":{"version":"1.0.0","dependencies":{"ui":{"version":"2.0.0"}}},"ui":{"version":"1.0.0"}}}`, map[string]string{
			"package.json": `{"dependencies":{"other":"^1.0.0","ui":"^1.0.0"}}`,
		}, []string{
			"npm update ui" + quietNPM,
			"npm install ui@1.1.0" + quietNPM,
		}, nil},
		{"npm, a workspace", "package-lock.json", `{"packages":{"":{"workspaces":["packages/*"]},"packages/web":{},"node_modules/ui":{"version":"1.0.0"}}}`, map[string]string{
			"package.json": `{"workspaces":["packages/*"]}`, "packages/web/package.json": `{"name":"@acme/web","dependencies":{"ui":"1.0.0"}}`,
		}, []string{
			"npm update ui" + quietNPM,
			"npm install ui@1.1.0" + quietNPM + " --workspace=@acme/web --save-exact",
		}, nil},
		{"npm, workspaces with versions of their own", "package-lock.json", `{"packages":{
			"":{"workspaces":{"packages":["packages/**"]}},"node_modules/ui":{"version":"1.0.0"},"node_modules/api":{"resolved":"packages/api","link":true},"node_modules/other":{"version":"1.0.0"},
			"packages/api":{},"packages/api/example":{},"packages/api/node_modules/ui":{"version":"2.0.0"},"packages/docs":{},"packages/docs/node_modules/ui":{"version":"2.0.4"},"packages/web":{}}}`, map[string]string{
			"package.json":                      `{"dependencies":{"other":"1.0.0","ui":"^1.0.0"}}`,
			"node_modules/other/package.json":   `{"name":"other","dependencies":{"ui":"1.0.0"}}`,
			"packages/api/package.json":         `{"name":"api","devDependencies":{"ui":"~2.0.0"}}`,
			"packages/api/example/package.json": `{"name":"example","dependencies":{"ui":"2.0.0"}}`,
			"packages/docs/package.json":        `{"name":"docs","dependencies":{"ui":"2.0.4"}}`,
			"packages/web/package.json":         `{"dependencies":{"ui":"1.0.0"}}`,
		}, []string{
			"npm update ui" + quietNPM,
			"npm install ui@1.1.0" + quietNPM + "\n" +
				"npm install ui@2.0.4" + quietNPM + " --workspace=api --save-prefix=~\n" +
				"npm install ui@2.0.4" + quietNPM + " --workspace=example --save-exact\n" +
				"npm install ui@1.1.0" + quietNPM + " --workspace=packages/web --save-exact",
		}, nil},
		{"npm, a linked folder that is no workspace", "package-lock.json", `{"packages":{"":{},"lib/local":{},"node_modules/ui":{"version":"1.0.0"}}}`, map[string]string{
			"package.json": `{"dependencies":{"local":"file:lib/local"}}`, "lib/local/package.json": `{"name":"local","dependencies":{"ui":"1.0.0"}}`,
		}, []string{
			"npm update ui" + quietNPM,
		}, nil},
		{"pnpm", "pnpm-lock.yaml", pnpmLock, nil, []string{
			"pnpm update --lockfile-only --ignore-scripts ui",
			"pnpm update --lockfile-only --ignore-scripts ui@1.1.0",
		}, nil},
		{"pnpm, a workspace", "pnpm-lock.yaml", pnpmLock, map[string]string{"pnpm-workspace.yaml": "packages: [web]\n"}, []string{
			"pnpm update --recursive --lockfile-only --ignore-scripts ui",
			"pnpm update --recursive --lockfile-only --ignore-scripts ui@1.1.0",
		}, nil},
		{"pnpm, below a workspace that it is no part of", "pnpm-lock.yaml", pnpmLock, map[string]string{"../../pnpm-workspace.yaml": "packages: [web]\n"}, []string{
			"pnpm update --ignore-workspace --lockfile-only --ignore-scripts ui",
			"pnpm update --ignore-workspace --lockfile-only --ignore-scripts ui@1.1.0",
		}, nil},
		{"pnpm, a workspace with a lockfile for each package", "pnpm-lock.yaml", pnpmLock, map[string]string{"../pnpm-workspace.yaml": "packages: [app]\nsharedWorkspaceLockfile: false\n"}, []string{
			"pnpm update --lockfile-only --ignore-scripts ui",
			"pnpm update --lockfile-only --ignore-scripts ui@1.1.0",
		}, nil},
		{"pnpm, the same in .npmrc", "pnpm-lock.yaml", pnpmLock, map[string]string{"../pnpm-workspace.yaml": "packages: [app]\n", "../.npmrc": "shared-workspace-lockfile = false\n"}, []string{
			"pnpm update --lockfile-only --ignore-scripts ui",
			"pnpm update --lockfile-only --ignore-scripts ui@1.1.0",
		}, nil},
		{"pnpm, two major versions", "pnpm-lock.yaml", pnpmWorkspace("1.0.0", "2.0.0"), nil, []string{
			"pnpm update --lockfile-only --ignore-scripts ui",
		}, nil},
		{"pnpm, a newer major version without the vulnerability", "pnpm-lock.yaml", pnpmWorkspace("1.0.0", "2.0.4"), nil, []string{
			"pnpm update --lockfile-only --ignore-scripts ui",
		}, nil},
		{"pnpm, a newer version without the vulnerability", "pnpm-lock.yaml", pnpmWorkspace("1.0.0", "1.1.3"), nil, []string{
			"pnpm update --lockfile-only --ignore-scripts ui",
			"pnpm update --lockfile-only --ignore-scripts ui@1.1.3",
		}, nil},
		{"pnpm, two release lines below 1.0", "pnpm-lock.yaml", pnpmWorkspace("0.2.0", "0.21.0"), nil, []string{
			"pnpm update --lockfile-only --ignore-scripts ui",
		}, nil},
		{"pnpm, another package brings a newer major version", "pnpm-lock.yaml", pnpmLock + "  ui@2.0.4: {}\n", nil, []string{
			"pnpm update --lockfile-only --ignore-scripts ui",
			"pnpm update --lockfile-only --ignore-scripts ui@1.1.0",
		}, nil},
		{"pnpm, only another package has the vulnerable version", "pnpm-lock.yaml", pnpmWorkspace("2.0.4") + "  ui@1.0.0: {}\n", nil, []string{
			"pnpm update --lockfile-only --ignore-scripts ui",
		}, nil},
		{"pnpm, an address", "pnpm-lock.yaml", "importers:\n  .:\n    dependencies:\n      ui: {version: https://example.com/ui.tgz}\npackages:\n  ui@https://example.com/ui.tgz: {version: 1.0.0}\n", nil, []string{
			"pnpm update --lockfile-only --ignore-scripts ui",
			"pnpm update --lockfile-only --ignore-scripts ui@1.1.0",
		}, nil},
		{"pnpm, a package of the workspace with the same name", "pnpm-lock.yaml", strings.Replace(pnpmWorkspace("1.0.0", "3.0.0"), "3.0.0(react@19.0.0)", "link:../ui", 1), nil, []string{
			"pnpm update --lockfile-only --ignore-scripts ui",
		}, nil},
		{"uv", "uv.lock", tomlLock, nil, []string{"uv lock --upgrade-package ui"}, nil},
		{"Poetry", "poetry.lock", tomlLock, nil, []string{"poetry update --no-interaction --lock ui"}, nil},
		{"PDM", "pdm.lock", tomlLock, nil, []string{"pdm update --no-sync ui"}, nil},
		{"PDM, a group", "pdm.lock", "[metadata]\ngroups = [\"default\", \"test\"]\n" + tomlLock, map[string]string{"pyproject.toml": "[dependency-groups]\ntest = [\"ui>=1\"]\n"}, []string{
			"pdm update --no-sync --group=test ui",
		}, nil},
		{"Go", "go.mod", goMod, nil, []string{goEnv + "go get example.com/ui@v1.1.0"}, []string{goEnv + "go mod tidy"}},
		{"Go, a module that go.mod names twice", "go.mod", "module example.com/app\n\ngo 1.0\n\nrequire example.com/ui v0.2.0\nrequire example.com/ui v1.0.0\n", nil, []string{
			goEnv + "go get example.com/ui@v1.1.0",
		}, []string{goEnv + "go mod tidy"}},
		{"Go, a vendor folder", "go.mod", goMod, map[string]string{"vendor/modules.txt": "# example.com/ui v1.0.0\n"}, []string{
			goEnv + "go get example.com/ui@v1.1.0",
		}, []string{goEnv + "go mod tidy", goEnv + "go mod vendor"}},
		{"Go, a workspace with a vendor folder", "go.mod", goMod, map[string]string{"../go.work": "go 1.0\n\nuse ./app\n", "../vendor/modules.txt": "## workspace\n# example.com/ui v1.0.0\n"}, []string{
			goEnv + "go get example.com/ui@v1.1.0",
		}, []string{goEnv + "go mod tidy", goWorkEnv + "go work vendor"}},
		{"Go, a workspace whose module has a vendor folder too", "go.mod", goMod, map[string]string{
			"../go.work": "go 1.0\n\nuse ./app\n", "../vendor/modules.txt": "## workspace\n", "vendor/modules.txt": "# example.com/ui v1.0.0\n",
		}, []string{
			goEnv + "go get example.com/ui@v1.1.0",
		}, []string{goEnv + "go mod tidy", goEnv + "go mod vendor", goWorkEnv + "go work vendor"}},
		{"Go, a workspace with its vendor folder next to the module", "go.mod", goMod, map[string]string{
			"go.work": "go 1.0\n\nuse .\nuse ./lib\n", "vendor/modules.txt": "## workspace\n# example.com/ui v1.0.0\n",
		}, []string{
			goEnv + "go get example.com/ui@v1.1.0",
		}, []string{goEnv + "go mod tidy", goWorkEnv + "go work vendor"}},
		{"Go, a vendor folder of its own in a workspace", "go.mod", goMod, map[string]string{"go.work": "go 1.0\n\nuse .\n", "vendor/modules.txt": "# example.com/ui v1.0.0\n"}, []string{
			goEnv + "go get example.com/ui@v1.1.0",
		}, []string{goEnv + "go mod tidy", goEnv + "go mod vendor"}},
		{"Go itself", "go.mod", "module example.com/app\n\ngo 1.0\n\ntoolchain go1.0.0\n", nil, []string{
			goEnv + "go get toolchain@go1.1.0",
		}, []string{goEnv + "go mod tidy"}},
		{"Cargo", "Cargo.lock", cargoLock, nil, []string{
			"cargo update --package ui@1.0.0",
			"cargo update --package ui@1.0.0 --precise 1.1.0",
		}, nil},
		{"Cargo, two versions", "Cargo.lock", cargoLock + strings.ReplaceAll(cargoLock, "1.0.0", "2.0.0"), nil, []string{
			"cargo update --package ui@1.0.0\ncargo update --package ui@2.0.0",
			"cargo update --package ui@1.0.0 --precise 1.1.0\ncargo update --package ui@2.0.0 --precise 2.0.4",
		}, nil},
		{"Bundler", "Gemfile.lock", gemLock, nil, []string{"bundle lock --update ui"}, nil},
		{"Composer", "composer.lock", phpLock, nil, []string{
			"composer update acme/ui --with-dependencies --no-install --no-scripts --no-plugins --no-interaction",
		}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			for helps, want := range map[bool][]string{
				false: slices.Concat(tt.attempts, tt.finish),
				true:  slices.Concat(tt.attempts[:1], tt.finish),
			} {
				dir := filepath.Join(t.TempDir(), "project")
				write(t, dir, "app/"+tt.file, tt.text)
				for name, text := range tt.more {
					write(t, dir, "app/"+name, text)
				}
				var ran []string
				tools := &fakeTools{installed: everyProgram, run: func(command execx.Command) (string, error) {
					ran = append(ran, asTyped(command))
					if command.Dir != filepath.Join(dir, "app") {
						t.Errorf("%s runs in %s", command, command.Dir)
					}
					if helps {
						write(t, dir, "app/"+tt.file, strings.NewReplacer("0.2.0", "0.2.5", "1.0.0", "1.1.0", "2.0.0", "2.0.4").Replace(tt.text))
					}
					return "", nil
				}}
				fixes := map[string]string{"ui": "0.2.5 1.1.0 2.0.4", "example.com/ui": "0.2.5 1.1.0", "acme/ui": "1.1.0", "go": "1.1.0"}
				apply(t, &Fixer{Runner: tools, Scan: vulnerable(fixes)}, dir)
				if ran, want := strings.Join(ran, "\n"), strings.Join(want, "\n"); ran != want {
					t.Errorf("helps %v: ran\n%s\nwant\n%s", helps, ran, want)
				}
			}
		})
	}
}

// People learn why a package manager cannot make an update.
func TestReasons(t *testing.T) {
	t.Parallel()
	const left, replaced = "still vulnerable: 1.0.0 in ", "go.mod: a replace line sets the version of example.com/ui, and Mendwire does not change replace lines"
	for _, tt := range []struct {
		name, file, text string
		ran              int
		want             string
	}{
		{"nothing special", "go.mod", goMod, 2, left + "go.mod"},
		{"a fork", "go.mod", "module example.com/app\n\nrequire example.com/old v1.0.0\n\nreplace example.com/old => example.com/ui v1.0.0\n", 0, replaced},
		{"a fork for one version", "go.mod", "module example.com/app\n\nrequire example.com/old v1.0.0\n\nreplace example.com/old v1.0.0 => example.com/ui v1.0.0\n", 0, replaced},
		{"a pinned module", "go.mod", goMod + "\nreplace example.com/ui => example.com/ui v1.0.0\n", 0, replaced},
		{"a line that ends with the update", "go.mod", strings.Replace(goMod, "v1.0.0", "v0.9.0", 1) + "\nreplace example.com/ui v0.9.0 => example.com/ui v1.0.0\n", 2, left + "go.mod"},
		{"a line for another module", "go.mod", goMod + "\nreplace example.com/old => example.com/fork v1.0.0\n", 2, left + "go.mod"},
		{"a fork that nothing asks for", "go.mod", goMod + "\nreplace example.com/old => example.com/ui v1.0.0\n", 2, left + "go.mod"},
		{"a fork for a version that is not in use", "go.mod", goMod + "require example.com/old v1.3.0\n\nreplace example.com/old v1.0.0 => example.com/ui v1.0.0\n", 2, left + "go.mod"},
		{"a fork next to a module that go can update", "go.mod", goMod + "require example.com/old v1.0.0\n\nreplace example.com/old => example.com/ui v1.0.0\n", 0, replaced},
		{"a pinned module with another version", "go.mod", strings.Replace(goMod, "v1.0.0", "v1.3.0", 1) + "\nreplace example.com/ui => example.com/ui v1.0.0\n", 0, replaced},
		{"a module pinned to a good version", "go.mod", goMod + "require example.com/old v1.0.0\n\nreplace example.com/old v1.0.0 => example.com/ui v1.3.0\n", 2, left + "go.mod"},
		{"a line with a good version", "go.mod", goMod + "\nreplace example.com/old => example.com/ui v1.3.0\n", 2, left + "go.mod"},
		{"pnpm", "pnpm-lock.yaml", pnpmLock, 2, left + "pnpm-lock.yaml"},
		{"pnpm, two major versions", "pnpm-lock.yaml", pnpmWorkspace("1.0.0", "2.0.4"), 1, "pnpm-lock.yaml: ui is in use as 1.0.0 and 2.0.4, and pnpm can only set the same version for all of them"},
		{"pnpm, a version that another package brings", "pnpm-lock.yaml", pnpmWorkspace("2.0.4") + "  ui@1.0.0: {}\n", 1, left + "pnpm-lock.yaml"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			write(t, dir, tt.file, tt.text)
			tools := &fakeTools{installed: everyProgram, run: func(execx.Command) (string, error) { return "", nil }}
			outcome := apply(t, &Fixer{Runner: tools, Scan: vulnerable(map[string]string{"example.com/ui": "1.1.0", "ui": "1.1.0 2.0.4"})}, dir)
			if outcome.Status != StatusFailed || outcome.Detail != tt.want || len(tools.ran) != tt.ran {
				t.Errorf("status %s, detail %q, ran %q", outcome.Status, outcome.Detail, tools.ran)
			}
		})
	}
}

// The command line calls the project ".", and the workspace is outside of it.
func TestPnpmWorkspaceAboveTheProject(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "pnpm-workspace.yaml", "packages: [web]\n")
	write(t, dir, "demo/pnpm-lock.yaml", pnpmLock)
	t.Chdir(filepath.Join(dir, "demo"))
	if scope, err := pnpmScope(request{root: ".", file: "pnpm-lock.yaml"}); err != nil || !slices.Equal(scope, []string{"--ignore-workspace"}) {
		t.Errorf("scope = %q, error %v", scope, err)
	}
}

// Private packages must not be looked up in the public registry.
func TestPnpmRegistriesOfAWorkspaceAbove(t *testing.T) {
	t.Parallel()
	const private = "@acme:registry=https://name:secret@npm.example.com/\n"
	for _, tt := range []struct {
		name  string
		files map[string]string // next to those that every case has
		lost  bool
	}{
		{"none", nil, false},
		{"the public one", map[string]string{".npmrc": "registry = https://registry.npmjs.org/\n//registry.npmjs.org/:_authToken=${TOKEN}\n"}, false},
		{"in .npmrc", map[string]string{".npmrc": private}, true},
		{"in pnpm-workspace.yaml", map[string]string{"pnpm-workspace.yaml": "registries:\n  default: https://registry.npmjs.org/\n  '@acme': 'http://localhost:4873/'\n"}, true},
		{"in one line", map[string]string{"pnpm-workspace.yaml": "registries: {default: https://registry.npmjs.org/, '@acme': https://npm.example.com}\n"}, true},
		{"as a key", map[string]string{"pnpm-workspace.yaml": "registries:\n  https://npm.example.com/:\n    scopes: ['@acme']\n"}, true},
		{"as a key, and the project names it", map[string]string{"pnpm-workspace.yaml": "registries:\n  https://npm.example.com/:\n    scopes: ['@acme']\n", "demo/.npmrc": "registry=https://npm.example.com/\n"}, false},
		{"in one line, and the project names both", map[string]string{
			"pnpm-workspace.yaml": "registries: {default: https://npm.example.org/, '@acme': 'https://npm.example.com/'}\n", "demo/.npmrc": "registry=https://npm.example.org/\n@acme:registry=https://npm.example.com/\n",
		}, false},
		{"in comments", map[string]string{"pnpm-workspace.yaml": "# https://pnpm.io/settings\npackages: [web] # like https://example.com\n", ".npmrc": "; registry=https://npm.example.com\n"}, false},
		{"the project names it", map[string]string{".npmrc": private, "demo/.npmrc": strings.Replace(private, "/\n", "\n", 1)}, false},
		{"the project names another one", map[string]string{".npmrc": private, "demo/.npmrc": "registry=https://npm.example.org\n"}, true},
		{"the project names a longer one", map[string]string{".npmrc": private, "demo/.npmrc": strings.Replace(private, "/\n", "/web\n", 1)}, true},
		{"the project names it in a comment", map[string]string{".npmrc": private, "demo/.npmrc": "# " + private}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			write(t, dir, "pnpm-workspace.yaml", "packages: [web]\n")
			write(t, dir, "demo/pnpm-lock.yaml", pnpmLock)
			for name, text := range tt.files {
				write(t, dir, name, text)
			}
			for command, next := range map[string]step{"in range": pnpmInRange, "by version": pnpmByVersion, "sync": pnpmSync} {
				vulnerable := change{model.Component{Name: "ui", Version: "1.0.0"}, "1.1.0"}
				commands, err := next(request{root: dir, file: "demo/pnpm-lock.yaml", name: "ui", changes: []change{vulnerable}})
				if tt.lost != (err != nil) || tt.lost != (len(commands) == 0) {
					t.Errorf("%s: commands %q, error %v", command, commands, err)
				}
				if err != nil && strings.Contains(err.Error(), "secret") {
					t.Errorf("%s: the reason shows a password: %v", command, err)
				}
			}
		})
	}
}

func TestSync(t *testing.T) {
	t.Parallel()
	tests := []struct {
		file string
		more map[string]string // other files next to it
		want []string
	}{
		{"package-lock.json", nil, []string{"npm install" + quietNPM}},
		{"npm-shrinkwrap.json", nil, []string{"npm install" + quietNPM}},
		{"pnpm-lock.yaml", nil, []string{"pnpm install --lockfile-only --ignore-scripts --no-frozen-lockfile"}},
		{"pnpm-lock.yaml", map[string]string{"pnpm-workspace.yaml": "packages: [web]\n"}, []string{"pnpm install --recursive --lockfile-only --ignore-scripts --no-frozen-lockfile"}},
		{"pnpm-lock.yaml", map[string]string{"../pnpm-workspace.yaml": "packages: [web]\n"}, []string{"pnpm install --ignore-workspace --lockfile-only --ignore-scripts --no-frozen-lockfile"}},
		{"uv.lock", nil, []string{"uv lock"}},
		{"poetry.lock", nil, []string{"poetry update --no-interaction --lock ui"}},
		{"pdm.lock", nil, []string{"pdm lock --update-reuse"}},
		{"go.mod", nil, []string{goEnv + "go mod tidy"}},
		{"go.mod", map[string]string{"vendor/modules.txt": "# example.com/ui v1.0.0\n"}, []string{goEnv + "go mod tidy", goEnv + "go mod vendor"}},
		{"Cargo.lock", nil, []string{"cargo update --workspace"}},
		{"Gemfile.lock", nil, []string{"bundle lock"}},
		{"composer.lock", nil, []string{"composer update ui --with-dependencies --no-install --no-scripts --no-plugins --no-interaction"}},
		{"Dockerfile", nil, nil},
	}
	tested := map[string]bool{}
	for _, tt := range tests {
		tested[tt.file] = true
	}
	for file := range tools {
		if !tested[file] {
			t.Errorf("%s has no test", file)
		}
	}
	for _, tt := range tests {
		t.Run(tt.file, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			for name, text := range tt.more {
				write(t, dir, "app/"+name, text)
			}
			var ran []string
			tools := &fakeTools{installed: everyProgram, run: func(command execx.Command) (string, error) {
				ran = append(ran, asTyped(command))
				if command.Dir != filepath.Join(dir, "app") {
					t.Errorf("%s runs in %s", command, command.Dir)
				}
				return "", nil
			}}
			plan := Plan{Name: "ui", Targets: []Target{{Path: "app/" + tt.file, To: "1.1.0"}}}
			if err := (&Fixer{Runner: tools}).Sync(context.Background(), dir, plan); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(ran, tt.want) {
				t.Errorf("ran %q, want %q", ran, tt.want)
			}
		})
	}
}

// composer.json can ask for another version of a second package too, and then
// the first command cannot work.
func TestSyncTriesTheNextWay(t *testing.T) {
	t.Parallel()
	const first, second = "composer update acme/ui --with-dependencies", "composer update --minimal-changes"
	for name, tt := range map[string]struct{ works, ran, reasons int }{
		"the first works":  {1, 1, 0},
		"the second works": {2, 2, 0},
		"none works":       {3, 2, 2},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var ran []string
			tools := &fakeTools{installed: everyProgram, run: func(command execx.Command) (string, error) {
				ran = append(ran, command.String())
				if len(ran) < tt.works {
					return "Your requirements could not be resolved", errors.New("exit status 2")
				}
				return "", nil
			}}
			err := (&Fixer{Runner: tools}).Sync(t.Context(), t.TempDir(), Plan{Name: "acme/ui", Targets: []Target{{Path: "composer.lock"}}})
			if len(ran) != tt.ran || !strings.HasPrefix(ran[0], first) || tt.ran > 1 && !strings.HasPrefix(ran[1], second) {
				t.Errorf("ran %q", ran)
			}
			if got := strings.Count(fmt.Sprint(err), "could not be resolved"); got != tt.reasons || (err != nil) != (tt.reasons > 0) {
				t.Errorf("error = %v", err)
			}
		})
	}
}

// PDM notes the path of Python on the computer where it ran.
func TestAFileOfTheProgramIsNoUpdate(t *testing.T) {
	t.Parallel()
	for name, before := range map[string]string{"missing before": "", "there before": "/home/ada/web/.venv/bin/python"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			write(t, dir, "web/pdm.lock", tomlLock)
			if before != "" {
				write(t, dir, "web/.pdm-python", before)
			}
			tools := &fakeTools{installed: []string{"pdm"}, run: func(command execx.Command) (string, error) {
				write(t, command.Dir, ".pdm-python", "/opt/python/bin/python")
				write(t, command.Dir, "pdm.lock", strings.Replace(tomlLock, "1.0.0", "1.0.1", 1))
				return "", nil
			}}
			fixer := &Fixer{Runner: tools, Scan: vulnerable(map[string]string{"ui": "1.0.1"})}
			if got := apply(t, fixer, dir); got.Status != StatusFixed {
				t.Errorf("outcome = %+v", got)
			}
			left, err := os.ReadFile(filepath.Join(dir, "web", ".pdm-python"))
			if string(left) != before || (err == nil) != (before != "") {
				t.Errorf("the file has %q, %v", left, err)
			}
		})
	}
}

func FuzzNpmLockfile(f *testing.F) {
	f.Add([]byte(`{"packages":{"":{"workspaces":["a/*"]},"a/b":{},"a/b/node_modules/ui":{"version":"1.0.0"},"node_modules/ui":{"version":"2.0.0"}}}`))
	f.Add([]byte(`{"packages":{"":{"workspaces":{}},"/":{},"/a/b":{},"../x":{},"a//":{},".":{}}}`))
	f.Add([]byte(`{"dependencies":{"ui":{"version":"1.0.0"}}}`))
	f.Fuzz(func(t *testing.T, text []byte) {
		var lock npmLockfile
		if json.Unmarshal(text, &lock) != nil {
			return
		}
		folders := lock.manifests()
		if folders[0] != "" {
			t.Errorf("folders = %q", folders)
		}
		for _, folder := range folders {
			lock.version(folder, "ui") // comes to an end
		}
	})
}
