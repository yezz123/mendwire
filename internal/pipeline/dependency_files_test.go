package pipeline

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/fix"
	"github.com/yezz123/mendwire/internal/inventory"
	"github.com/yezz123/mendwire/internal/scan"
	"github.com/yezz123/mendwire/internal/triage"
)

// bare is a computer without package managers.
type bare struct{}

func (bare) Run(context.Context, execx.Command) (string, error) {
	return "", errors.New("nothing is installed")
}
func (bare) Available(string) bool { return false }

// Three packages know dependency files by their names: fix updates them,
// inventory reads them, and triage takes no line of them as a proof and no
// change in them as a workaround. The names here are more than Mendwire knows,
// so that a file which is new in one of them has to be in the others too.
func TestDependencyFilesAreKnownEverywhere(t *testing.T) {
	t.Parallel()
	names := []string{
		"package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "pnpm-workspace.yaml", "yarn.lock", "bun.lock", "bun.lockb", "deno.lock",
		"uv.lock", "poetry.lock", "pdm.lock", "pylock.toml", "Pipfile.lock", "Pipfile", "pyproject.toml", "setup.cfg", "conda-lock.yml",
		"requirements.txt", "requirements-dev.txt", "constraints.txt", "constraints-dev.txt", "requirements/dev.txt",
		"go.mod", "go.sum", "go.work", "Cargo.lock", "Cargo.toml", "Gemfile.lock", "Gemfile", "gems.locked", "composer.lock", "composer.json",
		"mix.lock", "pubspec.lock", "Podfile.lock", "Package.resolved", "packages.lock.json", "gradle.lockfile", "libs.versions.toml", "pom.xml",
	}
	dir := t.TempDir()
	for _, name := range names {
		file := filepath.Join(dir, filepath.FromSlash(name))
		if err := errors.Join(os.MkdirAll(filepath.Dir(file), 0o750), os.WriteFile(file, nil, 0o600)); err != nil {
			t.Fatal(err)
		}
	}
	found, err := inventory.Project(dir, inventory.Options{})
	if err != nil {
		t.Fatal(err)
	}
	reads := func(name string) bool { // some empty files are a problem, but only when they are known
		return slices.Contains(found.Files, name) || slices.ContainsFunc(found.Problems, func(problem string) bool { return strings.HasPrefix(problem, name+": ") })
	}
	fixer := fix.Fixer{Runner: bare{}, Scan: func(context.Context, string) (scan.Result, error) { return scan.Result{}, nil }}
	withTool := 0
	for _, name := range names {
		outcome, _ := fixer.Apply(context.Background(), dir, fix.Plan{Targets: []fix.Target{{Path: name}}}, scan.Result{})
		if strings.HasSuffix(outcome.Detail, "is not installed") {
			withTool++
			if !reads(name) {
				t.Errorf("fix updates %s, but inventory does not read it", name)
			}
		}
		if reads(name) && !triage.Declares(name) {
			t.Errorf("inventory reads %s, but triage takes it for code", name)
		}
	}
	if withTool < 10 {
		t.Errorf("only %d files have a tool, so this test does not see them any more", withTool)
	}
}

func TestInstalledPackagesAreLeftOutEverywhere(t *testing.T) {
	t.Parallel()
	for _, folder := range []string{
		".git", "node_modules", "bower_components", "vendor", ".venv", "venv", "env", "site-packages", "__pycache__", ".tox", ".nox", ".eggs",
		".next", ".nuxt", ".yarn", ".cache", ".gradle", ".terraform", "target", "build", "dist", "out", "src",
	} {
		dir := t.TempDir()
		if err := errors.Join(os.Mkdir(filepath.Join(dir, folder), 0o750), os.WriteFile(filepath.Join(dir, folder, "uv.lock"), nil, 0o600)); err != nil {
			t.Fatal(err)
		}
		found, err := inventory.Project(dir, inventory.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if len(found.Files) == 0 && !triage.SkipFolder(folder) {
			t.Errorf("inventory leaves out %s, but triage searches it", folder)
		}
	}
}
