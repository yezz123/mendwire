package fix

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/inventory"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/scan"
	"github.com/yezz123/mendwire/internal/version"
)

// fakeTools answers commands from a table, so tests need no package managers.
type fakeTools struct {
	installed []string
	run       func(command execx.Command) (string, error)
	ran       []string
}

func (f *fakeTools) Available(name string) bool { return slices.Contains(f.installed, name) }

func (f *fakeTools) Run(_ context.Context, command execx.Command) (string, error) {
	f.ran = append(f.ran, command.String())
	return f.run(command)
}

type fakeImages map[string]string

func (f fakeImages) Digest(_ context.Context, image, tag string) (string, bool, error) {
	digest, ok := f[image+":"+tag]
	return digest, ok, nil
}

// vulnerable reports every named component below a version. A name with several
// versions, such as "1.1.0 2.0.4", has a fix for each major version.
func vulnerable(fixes map[string]string) func(context.Context, string) (scan.Result, error) {
	return func(_ context.Context, dir string) (scan.Result, error) {
		found, err := inventory.Project(dir, inventory.Options{})
		result := scan.Result{Files: found.Files, Problems: found.Problems, Found: found.Components}
		for _, component := range found.Components {
			versions := strings.Fields(fixes[component.Name])
			for _, fixed := range versions {
				ownLine := len(versions) == 1 || version.Major(fixed) == version.Major(component.Version)
				if ownLine && !component.Floating && version.Compare(component.Version, fixed) < 0 {
					result.Findings = append(result.Findings, model.Finding{
						Component: component, FixedVersion: fixed, Advisory: model.Advisory{ID: "CVE-" + component.Name, Severity: model.SeverityHigh},
					})
				}
			}
		}
		return result, err
	}
}

func write(t *testing.T, dir, name, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, dir, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func apply(t *testing.T, fixer *Fixer, dir string) Outcome {
	t.Helper()
	before, err := fixer.Scan(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	plans := Plans(before.Findings)
	if len(plans) != 1 {
		t.Fatalf("got %d plans, want 1", len(plans))
	}
	outcome, err := fixer.Apply(context.Background(), dir, plans[0], before)
	if err != nil {
		t.Fatal(err)
	}
	return outcome
}

func lock(version string) string {
	return `{"lockfileVersion":3,"packages":{"node_modules/next":{"version":"` + version + `"}}}`
}

func TestNpmFallsBackToAnExactInstall(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write(t, dir, "web/package.json", `{"dependencies":{"next":"16.0.1"}}`)
	write(t, dir, "web/package-lock.json", lock("16.0.1"))
	tools := &fakeTools{installed: []string{"npm"}, run: func(command execx.Command) (string, error) {
		if command.Args[0] == "install" { // update leaves a pinned package alone
			write(t, dir, "web/package-lock.json", lock("16.0.9"))
		}
		return "", nil
	}}
	outcome := apply(t, &Fixer{Runner: tools, Scan: vulnerable(map[string]string{"next": "16.0.9"})}, dir)
	if outcome.Status != StatusFixed || len(outcome.Resolved) != 1 {
		t.Errorf("outcome = %+v", outcome)
	}
	if len(tools.ran) != 2 || !strings.Contains(tools.ran[1], "next@16.0.9") || !strings.Contains(tools.ran[1], "--save-exact") {
		t.Errorf("ran %q", tools.ran)
	}
	if !strings.HasPrefix(outcome.Commands[0], "web$ npm update next") {
		t.Errorf("commands = %q", outcome.Commands)
	}
}

// Cargo refuses to update a version that is not in the lockfile any more.
func TestEachAttemptStartsFromTheLockfile(t *testing.T) {
	t.Parallel()
	crates := func(versions string) string {
		var out strings.Builder
		for value := range strings.FieldsSeq(versions) {
			out.WriteString(strings.Replace(cargoLock, "1.0.0", value, 1))
		}
		return out.String()
	}
	for _, tt := range []struct {
		name  string
		works map[string]string // the versions after each command that works
		ran   []string
		told  int // failed commands that people hear about
	}{
		{"the first update is not enough", map[string]string{
			"ui@1.0.0":                 "1.0.5 2.0.0",
			"ui@2.0.0":                 "1.0.5 2.0.4",
			"ui@1.0.5 --precise 1.1.0": "1.1.0 2.0.4",
		}, []string{"ui@1.0.0", "ui@2.0.0", "ui@1.0.5 --precise 1.1.0"}, 0},
		{"one update removes the other version", map[string]string{"ui@1.0.0": "1.1.0"}, []string{"ui@1.0.0", "ui@2.0.0"}, 0},
		{"no update works", nil, []string{"ui@1.0.0", "ui@2.0.0", "ui@1.0.0 --precise 1.1.0", "ui@2.0.0 --precise 2.0.4"}, 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			write(t, dir, "Cargo.lock", crates("1.0.0 2.0.0"))
			var ran []string
			tools := &fakeTools{installed: []string{"cargo"}, run: func(command execx.Command) (string, error) {
				crate := strings.TrimPrefix(command.String(), "cargo update --package ")
				ran = append(ran, crate)
				versions, ok := tt.works[crate]
				if !ok {
					return "error: package ID specification did not match any packages", errors.New("exit status 101")
				}
				write(t, dir, "Cargo.lock", crates(versions))
				return "", nil
			}}
			outcome := apply(t, &Fixer{Runner: tools, Scan: vulnerable(map[string]string{"ui": "1.1.0 2.0.4"})}, dir)
			if fixed := outcome.Status == StatusFixed; fixed != (tt.told == 0) || !slices.Equal(ran, tt.ran) {
				t.Errorf("status %s, ran %q", outcome.Status, ran)
			}
			if told := strings.Count(outcome.Detail, "exit status 101"); told != tt.told {
				t.Errorf("detail = %q", outcome.Detail)
			}
		})
	}
}

func TestOutcomes(t *testing.T) {
	t.Parallel()
	uv := func(versions ...string) string {
		var out strings.Builder
		for _, value := range versions {
			out.WriteString("[[package]]\nname = \"pillow\"\nversion = \"" + value + "\"\nsource = { registry = \"x\" }\n\n")
		}
		return out.String()
	}
	tests := []struct {
		name      string
		after     string
		err       error
		installed []string
		want      Status
		detail    string
	}{
		{"every version updated", uv("13.0.0"), nil, []string{"uv"}, StatusFixed, ""},
		{"one Python version is stuck", uv("11.3.0", "13.0.0"), nil, []string{"uv"}, StatusPartial, "still vulnerable: 11.3.0 in uv.lock"},
		{"no version is new enough", uv("11.4.0", "12.1.0"), nil, []string{"uv"}, StatusFailed, "still vulnerable: 11.4.0 in uv.lock, 12.1.0 in uv.lock"},
		{"the resolver refuses", uv("11.3.0", "12.0.0"), errors.New("exit 1"), []string{"uv"}, StatusFailed, "No solution"},
		{"tool not installed", uv("11.3.0", "12.0.0"), nil, nil, StatusUnsupported, "uv is not installed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			write(t, dir, "uv.lock", uv("11.3.0", "12.0.0"))
			tools := &fakeTools{installed: tt.installed, run: func(execx.Command) (string, error) {
				write(t, dir, "uv.lock", tt.after)
				return "No solution found", tt.err
			}}
			outcome := apply(t, &Fixer{Runner: tools, Scan: vulnerable(map[string]string{"pillow": "13.0.0"})}, dir)
			if outcome.Status != tt.want || !strings.Contains(outcome.Detail, tt.detail) {
				t.Errorf("status %s, detail %q", outcome.Status, outcome.Detail)
			}
		})
	}
}

// An update can work although a later command fails. People hear about it then.
func TestFailedCommandsAreTold(t *testing.T) {
	t.Parallel()
	const get, tidy = "go get example.com/ui@v1.1.0", "go mod tidy"
	for _, tt := range []struct {
		name, fails string
		ran         []string
		want        Status
		detail      string
	}{
		{"everything works", "", []string{get, tidy}, StatusFixed, ""},
		{"the update fails", get, []string{get}, StatusFailed, get + ": exit status 1\ngo: key [removed]"},
		{"the clean-up fails", tidy, []string{get, tidy}, StatusFixed, tidy + ": exit status 1\ngo: key [removed]"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			write(t, dir, "go.mod", goMod)
			tools := &fakeTools{installed: []string{"go"}, run: func(command execx.Command) (string, error) {
				if command.String() == tt.fails {
					return "go: key ghp_" + strings.Repeat("a", 36), errors.New("exit status 1")
				}
				write(t, dir, "go.mod", strings.Replace(goMod, "v1.0.0", "v1.1.0", 1))
				return "", nil
			}}
			outcome := apply(t, &Fixer{Runner: tools, Scan: vulnerable(map[string]string{"example.com/ui": "1.1.0"})}, dir)
			if outcome.Status != tt.want || outcome.Detail != tt.detail || !slices.Equal(tools.ran, tt.ran) {
				t.Errorf("status %s, detail %q, ran %q", outcome.Status, outcome.Detail, tools.ran)
			}
		})
	}
}

// A second attempt without a command does not hide why the first one failed.
func TestTheOnlyCommandFails(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write(t, dir, "package.json", `{"dependencies":{"other":"1.0.0"}}`)
	write(t, dir, "package-lock.json", npmLock)
	tools := &fakeTools{installed: everyProgram, run: func(execx.Command) (string, error) { return "no network", errors.New("exit status 1") }}
	outcome := apply(t, &Fixer{Runner: tools, Scan: vulnerable(map[string]string{"ui": "1.1.0"})}, dir)
	if len(tools.ran) != 1 || !strings.Contains(outcome.Detail, "no network") {
		t.Errorf("detail %q, ran %q", outcome.Detail, tools.ran)
	}
}

// Nobody knows the outcome of an update that was stopped.
func TestStoppedUpdate(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write(t, dir, "uv.lock", tomlLock)
	ctx, cancel := context.WithCancel(t.Context())
	tools := &fakeTools{installed: everyProgram, run: func(execx.Command) (string, error) {
		cancel()
		return "", errors.New("signal: killed")
	}}
	fixer := &Fixer{Runner: tools, Scan: vulnerable(map[string]string{"ui": "1.1.0"})}
	before, err := fixer.Scan(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	if outcome, err := fixer.Apply(ctx, dir, Plans(before.Findings)[0], before); !errors.Is(err, context.Canceled) {
		t.Errorf("outcome %+v, error %v", outcome, err)
	}
}

// Only the last lines are shown. They must not hold the rest of a key whose
// first line is cut off.
func TestLongKeyIsHidden(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write(t, dir, "uv.lock", tomlLock)
	output := "-----BEGIN PRIVATE KEY-----\n" + strings.Repeat("c2VjcmV0\n", 40) + "-----END PRIVATE KEY-----\nno network\n"
	tools := &fakeTools{installed: everyProgram, run: func(execx.Command) (string, error) { return output, errors.New("exit status 1") }}
	outcome := apply(t, &Fixer{Runner: tools, Scan: vulnerable(map[string]string{"ui": "1.1.0"})}, dir)
	if strings.Contains(outcome.Detail, "c2VjcmV0") || !strings.Contains(outcome.Detail, "no network") {
		t.Errorf("detail = %q", outcome.Detail)
	}
}
