package cli

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/execx"
)

func TestFix(t *testing.T) {
	t.Parallel()
	app := newApp(t)
	app.Runner = fakeNPM{}
	dir := filepath.Join(origin(t), "acme", "web.git")
	lock := filepath.Join(dir, "package-lock.json")
	contains(t, app.do(ExitOK, "fix", dir, "--dry-run"), "left-pad: 1.0.0, needs 1.0.1 or later")
	if read(t, lock) != lockfile("1.0.0") {
		t.Error("the dry run changed the lockfile")
	}
	contains(t, app.do(ExitOK, "fix", dir), "fixed, now 1.0.1: 1 resolved, 0 left, 0 new")
	if got := read(t, lock); got != lockfile("1.0.1") {
		t.Errorf("lockfile = %s", got)
	}
}

// brokenNPM fails, and says why.
type brokenNPM struct{ says string }

func (brokenNPM) Available(string) bool { return true }

func (b brokenNPM) Run(context.Context, execx.Command) (string, error) {
	return b.says, errors.New("npm: exit status 1")
}

// A script can tell an update that failed from a check that could not finish.
func TestFixExitCodes(t *testing.T) {
	t.Parallel()
	vulnerable := project(t, map[string]string{"package-lock.json": lockfile("1.0.0")})
	app := newApp(t)
	app.Runner = brokenNPM{"npm error no network"}
	contains(t, app.do(ExitFindings, "fix", vulnerable), "failed, now 1.0.0: 0 resolved, 1 left, 0 new", "npm error no network", "Some vulnerabilities are left.")
	app.Endpoints.OSV += "/missing"
	contains(t, app.do(ExitError, "fix", vulnerable), "the check is incomplete: osv: ")
}

// CISA's list can make a vulnerability count that fix would leave alone.
func TestFixWithoutTheListOfExploitedVulnerabilities(t *testing.T) {
	t.Parallel()
	const missing = "the check is incomplete: cisa-kev: "
	for name, tt := range map[string]struct {
		version, failOn string
		args            []string
		runner          execx.Runner
		want            int
		text            string
	}{
		"it could ask for an update": {"1.0.0", "critical", nil, brokenNPM{}, ExitError, missing},
		"a dry run":                  {"1.0.0", "critical", []string{"--dry-run"}, brokenNPM{}, ExitError, missing},
		"updates for all":            {"1.0.0", "critical", []string{"--dry-run", "--all"}, brokenNPM{}, ExitOK, "left-pad: 1.0.0, needs 1.0.1 or later"},
		"an update that worked":      {"1.0.0", "high", nil, fakeNPM{}, ExitOK, "fixed, now 1.0.1"},
		"an update that failed":      {"1.0.0", "high", nil, brokenNPM{}, ExitError, "Some vulnerabilities are left.\nmendwire: " + missing},
		"no vulnerability":           {"1.0.1", "critical", nil, brokenNPM{}, ExitOK, "Nothing to update."},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			app := newApp(t)
			app.Endpoints.KEV += "/missing"
			app.Runner = tt.runner
			dir := project(t, map[string]string{"package-lock.json": lockfile(tt.version), "mendwire.yml": "version: 1\nfail_on: " + tt.failOn + "\n"})
			contains(t, app.do(tt.want, append([]string{"fix", dir}, tt.args...)...), tt.text)
		})
	}
}

func TestFixNamesTheFixOfEachVersion(t *testing.T) {
	t.Parallel()
	app := newApp(t)
	flaws := []flaw{{id: "GHSA-2", version: "2.0.0", fixed: "2.1.0"}, {id: "GHSA-3", version: "1.0.0", fixed: "1.0.1"}, {id: "GHSA-4", version: "1.0.5", fixed: "2.1.0"}}
	for i := range flaws {
		flaws[i].ecosystem, flaws[i].name = "npm", "left-pad"
	}
	app.Endpoints.OSV = osv(t, flaws...)
	dir := project(t, map[string]string{
		"a/package-lock.json": lockfile("2.0.0"), "b/package-lock.json": lockfile("1.0.0"), "c/package-lock.json": lockfile("1.0.5"),
	})
	contains(t, app.do(ExitOK, "fix", dir, "--dry-run"), "left-pad: 1.0.0, needs 1.0.1 or later; 1.0.5, 2.0.0, needs 2.1.0 or later\n")
}

func TestFixSaysWhatAllWouldUpdate(t *testing.T) {
	t.Parallel()
	app := newApp(t)
	app.Endpoints.OSV = osv(t, flaw{id: "GHSA-2", alias: "CVE-2026-2", ecosystem: "npm", name: "left-pad", version: "1.0.0", fixed: "1.0.1"})
	dir := project(t, map[string]string{"package-lock.json": lockfile("1.0.0"), "mendwire.yml": "version: 1\nfail_on: critical\n"})
	contains(t, app.do(ExitOK, "fix", dir), "Nothing that fails the check has an update. With --all, fix makes 1 less urgent update.")
	contains(t, app.do(ExitOK, "fix", dir, "--all"), "fixed, now 1.0.1: 1 resolved, 0 left, 0 new")
	contains(t, app.do(ExitOK, "fix", dir), "Nothing to update.")
}

func TestFixLeavesFilesItCannotUpdate(t *testing.T) {
	t.Parallel()
	dir := project(t, map[string]string{"yarn.lock": "left-pad@^1.0.0:\n  version \"1.0.0\"\n"})
	contains(t, newApp(t).do(ExitFindings, "fix", dir), "unsupported, now 1.0.0: 0 resolved, 1 left, 0 new", "yarn.lock: unsupported: Mendwire cannot update this file")
}

func TestFixOnlyNamedPackages(t *testing.T) {
	t.Parallel()
	vulnerable, clean := project(t, map[string]string{"package-lock.json": lockfile("1.0.0")}), project(t, map[string]string{"package-lock.json": lockfile("1.0.1")})
	for name, tt := range map[string]struct {
		dir, name string
		want      int
		text      string
	}{
		"as written":       {vulnerable, "left-pad", ExitOK, "left-pad: 1.0.0, needs 1.0.1 or later"},
		"another spelling": {vulnerable, "Left_Pad", ExitOK, "left-pad: 1.0.0, needs 1.0.1 or later"},
		"no update needed": {clean, "left-pad", ExitOK, "Nothing to update."},
		"mistyped":         {vulnerable, "lfet-pad", ExitError, "lfet-pad is not among the packages and runtimes that were checked"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			contains(t, newApp(t).do(tt.want, "fix", tt.dir, "--dry-run", "--package", tt.name), tt.text)
		})
	}
}

func goMod(cookies, crypto string) string {
	return "module example.test/app\n\ngo 1.24\n\nrequire (\n\texample.test/cookies v" + cookies + "\n\texample.test/crypto v" + crypto + "\n)\n"
}

// fakeGo updates modules the way Go does: cookies 1.1.0 needs crypto 1.2.0, so
// asking for an older crypto takes cookies back as well.
type fakeGo struct {
	t   *testing.T
	ran []string
}

func (*fakeGo) Available(string) bool { return true }

func (f *fakeGo) Run(_ context.Context, command execx.Command) (string, error) {
	line := command.String()
	f.ran = append(f.ran, line)
	switch {
	case strings.Contains(line, "example.test/cookies@v1.1.0"):
		writeFiles(f.t, command.Dir, map[string]string{"go.mod": goMod("1.1.0", "1.2.0")})
	case strings.Contains(line, "example.test/crypto@v1.1.0"):
		writeFiles(f.t, command.Dir, map[string]string{"go.mod": goMod("1.0.0", "1.1.0")})
	}
	return "", nil
}

func TestFixDoesNotUndoItsOwnUpdates(t *testing.T) {
	t.Parallel()
	app := newApp(t)
	tool := &fakeGo{t: t}
	app.Runner = tool
	app.Endpoints.OSV = osv(t,
		flaw{id: "GO-1", alias: "CVE-2026-1", ecosystem: "Go", name: "example.test/cookies", version: "1.0.0", fixed: "1.1.0"},
		flaw{id: "GO-2", alias: "CVE-2026-2", ecosystem: "Go", name: "example.test/crypto", version: "1.0.0", fixed: "1.1.0"})
	dir := project(t, map[string]string{"go.mod": goMod("1.0.0", "1.0.0")})
	contains(t, app.do(ExitOK, "fix", dir), "example.test/cookies: 1.0.0, needs 1.1.0 or later\n  fixed, now 1.1.0: 1 resolved, 0 left, 0 new\n")
	if got := read(t, filepath.Join(dir, "go.mod")); got != goMod("1.1.0", "1.2.0") {
		t.Errorf("go.mod after %q:\n%s", tool.ran, got)
	}
	app.do(ExitOK, "check", dir)
}
