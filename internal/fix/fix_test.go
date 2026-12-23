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
		for _, value := range strings.Fields(versions) {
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

// A vulnerability is resolved when what took the place of the old version does
// not have it. Each scan lists the versions with their vulnerabilities.
func TestResolved(t *testing.T) {
	t.Parallel()
	read := func(text string) scan.Result {
		result := scan.Result{Files: []string{"uv.lock"}}
		for installed := range strings.SplitSeq(text, ",") {
			fields := strings.Fields(installed)
			if len(fields) == 0 {
				continue
			}
			component := model.Component{Ecosystem: "PyPI", Name: "pillow", Version: fields[0], Path: "uv.lock"}
			result.Found = append(result.Found, component)
			for _, id := range fields[1:] {
				result.Findings = append(result.Findings, model.Finding{Component: component, FixedVersion: "13.0.0", Advisory: model.Advisory{ID: id}})
			}
		}
		return result
	}
	for _, tt := range []struct {
		name, before, after, resolved string
		status                        Status
	}{
		{"everything", "11.3.0 CVE-1 CVE-2", "13.0.0", "11.3.0 CVE-1, 11.3.0 CVE-2", StatusFixed},
		{"the new version has one of them", "11.3.0 CVE-1 CVE-2", "12.1.0 CVE-2", "11.3.0 CVE-1", StatusPartial},
		{"the new version has the same", "11.3.0 CVE-1", "12.1.0 CVE-1", "", StatusFailed},
		{"two versions become one that has it", "1.0.0 CVE-1, 1.0.2 CVE-1", "1.0.5 CVE-1", "", StatusFailed},
		{"the lower release line is fixed", "1.0.0 CVE-1, 2.0.0 CVE-1", "1.1.0, 2.0.1 CVE-1", "1.0.0 CVE-1", StatusPartial},
		{"the higher release line is fixed", "1.0.0 CVE-1, 2.0.0 CVE-1", "1.0.5 CVE-1, 2.0.4", "2.0.0 CVE-1", StatusPartial},
		{"one version stays", "1.0.0 CVE-1, 2.0.0 CVE-1", "1.1.0, 2.0.0 CVE-1", "1.0.0 CVE-1", StatusPartial},
		{"only a version that has it is left", "1.0.0 CVE-1, 2.0.0 CVE-1", "2.0.0 CVE-1", "", StatusFailed},
		{"only a good version is left", "1.0.0 CVE-1, 2.0.4", "2.0.4", "1.0.0 CVE-1", StatusFixed},
		{"it moves past a good version", "1.0.0 CVE-1, 1.2.0", "1.2.0, 2.0.1 CVE-1", "", StatusFailed},
		{"an older version has it", "2.0.0 CVE-1", "1.0.0, 1.9.0 CVE-1", "", StatusFailed},
		{"the package is gone", "1.0.0 CVE-1", "", "1.0.0 CVE-1", StatusFixed},
		{"numbers that look alike", "6.0.0 CVE-15, 56.0.0 CVE-1", "6.0.0 CVE-15, 57.0.0", "56.0.0 CVE-1", StatusPartial},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			before := read(tt.before)
			fixer := &Fixer{Scan: func(context.Context, string) (scan.Result, error) { return read(tt.after), nil }}
			outcome, err := fixer.Verify(context.Background(), "", Plans(before.Findings)[0], before)
			if err != nil {
				t.Fatal(err)
			}
			var resolved []string
			for _, finding := range outcome.Resolved {
				resolved = append(resolved, finding.Component.Version+" "+finding.Advisory.ID)
			}
			if got := strings.Join(resolved, ", "); got != tt.resolved || outcome.Status != tt.status {
				t.Errorf("status %s, resolved %q, want %s, %q", outcome.Status, got, tt.status, tt.resolved)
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
		{"the update fails", get, []string{get}, StatusFailed, get + ": exit status 1\ngo: this is why"},
		{"the clean-up fails", tidy, []string{get, tidy}, StatusFixed, tidy + ": exit status 1\ngo: this is why"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			write(t, dir, "go.mod", goMod)
			tools := &fakeTools{installed: []string{"go"}, run: func(command execx.Command) (string, error) {
				if command.String() == tt.fails {
					return "go: this is why", errors.New("exit status 1")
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

func TestALostLockfileIsNotAFix(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write(t, dir, "package-lock.json", lock("16.0.1"))
	tools := &fakeTools{installed: []string{"npm"}, run: func(execx.Command) (string, error) {
		return "", os.Remove(filepath.Join(dir, "package-lock.json"))
	}}
	fixer := &Fixer{Runner: tools, Scan: vulnerable(map[string]string{"next": "16.0.9"})}
	before, _ := fixer.Scan(context.Background(), dir)
	if outcome, err := fixer.Apply(context.Background(), dir, Plans(before.Findings)[0], before); err == nil {
		t.Errorf("outcome = %+v", outcome)
	}
}

func TestNewFindingsAreReported(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write(t, dir, "package-lock.json", lock("16.0.1"))
	tools := &fakeTools{installed: []string{"npm"}, run: func(execx.Command) (string, error) {
		write(t, dir, "package-lock.json", `{"packages":{"node_modules/next":{"version":"16.0.9"},"node_modules/new":{"version":"1.0.0"}}}`)
		return "", nil
	}}
	outcome := apply(t, &Fixer{Runner: tools, Scan: vulnerable(map[string]string{"next": "16.0.9", "new": "2.0.0"})}, dir)
	if len(outcome.Introduced) != 1 || outcome.Introduced[0].Component.Name != "new" {
		t.Errorf("introduced = %+v", outcome.Introduced)
	}
}

func TestEditsKeepTheRestOfTheFile(t *testing.T) {
	t.Parallel()
	old, fresh := "sha256:"+strings.Repeat("a", 64), "sha256:"+strings.Repeat("b", 64)
	images := fakeImages{
		"node:26.15.1-alpine": fresh, "node:26.15.1": fresh, "node:26.15.1-slim": fresh, "node:24.5.1": fresh,
		"postgres:13.21": fresh, "postgres:15.13-alpine": fresh, "eclipse-temurin:17.0.11_9": fresh,
	}
	tests := []struct{ name, file, before, after, detail string }{
		{"image tag", "Dockerfile", "FROM node:26.14.0-alpine AS v26.14.0\nRUN echo 26.14.0\n", "FROM node:26.15.1-alpine AS v26.14.0\nRUN echo 26.14.0\n", ""},
		{"tag and digest", "Dockerfile", "FROM docker.io/library/node:26.14.0-slim@" + old + "\n", "FROM docker.io/library/node:26.15.1-slim@" + fresh + "\n", ""},
		{"build argument", "Dockerfile", "ARG NODE=26.14.0\n\nFROM node:${NODE}\n", "ARG NODE=26.15.1\n\nFROM node:${NODE}\n", ""},
		{"build argument with a suffix", "Dockerfile", "ARG NODE=26.14.0\nFROM --platform=linux/amd64 node:${NODE}-bookworm AS build\n", "", "node:26.15.1-bookworm does not exist"},
		{"build argument with the only suffix there is", "Dockerfile", "ARG PG=15.3\nFROM postgres:${PG}-alpine\n", "ARG PG=15.13\nFROM postgres:${PG}-alpine\n", ""},
		{"two arguments in one tag", "Dockerfile", "ARG NODE=26.14.0 ALPINE=\"3.20\"\nFROM node:${NODE}-alpine$ALPINE\n", "", "node:26.15.1-alpine3.20 does not exist"},
		{"argument with an image", "Dockerfile", "ARG BASE=node:26.14.0\nFROM ${BASE}-bookworm\n", "", "node:26.15.1-bookworm does not exist"},
		{"argument that a stage sets again", "Dockerfile", "ARG NODE=26.14.0\nFROM node:${NODE}\nARG NODE=1\nFROM node:${NODE}-bookworm\n", "", "node:26.15.1-bookworm does not exist"},
		{"argument in another argument", "Dockerfile", "ARG NODE=26.14.0\nARG TAG=${NODE}-bookworm\nFROM node:${NODE} AS build\nFROM node:${TAG}\n", "", "node:26.15.1-bookworm does not exist"},
		{"argument on a continued line", "Dockerfile", "arg NODE=26.14.0\r\nfrom \\\r\n  node:${NODE}-bookworm\r\n", "", "node:26.15.1-bookworm does not exist"},
		{"argument in a comment", "Dockerfile", "ARG NODE=26.14.0\nFROM node:${NODE}\n# The old image: node:${NODE}-bookworm\n", "ARG NODE=26.15.1\nFROM node:${NODE}\n# The old image: node:${NODE}-bookworm\n", ""},
		{"argument in a text", "Dockerfile", "ARG NODE=26.14.0\nFROM node:${NODE}\nLABEL was=\"built from node:${NODE}-bookworm\"\n", "ARG NODE=26.15.1\nFROM node:${NODE}\nLABEL was=\"built from node:${NODE}-bookworm\"\n", ""},
		{"argument of a private image too", "Dockerfile", "ARG VERSION=26.14.0\nFROM registry.example.com/app:${VERSION}-bookworm\nFROM node:${VERSION}\n", "ARG VERSION=26.15.1\nFROM registry.example.com/app:${VERSION}-bookworm\nFROM node:${VERSION}\n", ""},
		{"environment variable", "Dockerfile", "FROM alpine:3.22\nENV NODE_VERSION 26.14.0\n", "FROM alpine:3.22\nENV NODE_VERSION 26.15.1\n", ""},
		{"continued line", "Dockerfile", "FROM \\\n  node:26.14.0-alpine\n", "FROM \\\n  node:26.15.1-alpine\n", ""},
		{"argument next to a digest", "Dockerfile", "ARG NODE=26.14.0\nFROM node:${NODE}@" + old + "\n", "", "pinned by digest"},
		{"registry in an argument, tag and digest", "Dockerfile", "ARG REGISTRY=docker.io/library\nFROM ${REGISTRY}/node:26.14.0-slim@" + old + "\n", "ARG REGISTRY=docker.io/library\nFROM ${REGISTRY}/node:26.15.1-slim@" + fresh + "\n", ""},
		{"image in an argument next to a digest", "Dockerfile", "ARG BASE=node:26.14.0-alpine\nFROM ${BASE}@" + old + "\n", "", "pinned by digest"},
		{"argument and a digest of another image", "Dockerfile", "ARG NODE=26.14.0\nFROM --platform=$BUILDPLATFORM golang:1.27.5@" + old + " AS build\nFROM node:${NODE}\n", "ARG NODE=26.15.1\nFROM --platform=$BUILDPLATFORM golang:1.27.5@" + old + " AS build\nFROM node:${NODE}\n", ""},
		{"argument and a digest of another argument", "Dockerfile", "ARG NODE=26.14.0\nARG ALPINE=3.22\nFROM alpine:${ALPINE}@" + old + "\nFROM node:${NODE}\n", "ARG NODE=26.15.1\nARG ALPINE=3.22\nFROM alpine:${ALPINE}@" + old + "\nFROM node:${NODE}\n", ""},
		{"missing image", "Dockerfile", "FROM node:26.14.0-bookworm\n", "", "node:26.15.1-bookworm does not exist"},
		{"compose", "compose.yml", "services:\n  web:\n    image: \"node:26.14.0-alpine\"\n", "services:\n  web:\n    image: \"node:26.15.1-alpine\"\n", ""},
		{"compose with a default", "compose.yml", "services:\n  web:\n    image: \"node:${NODE:-26.14.0}-alpine\"\n", "services:\n  web:\n    image: \"node:${NODE:-26.15.1}-alpine\"\n", ""},
		{"compose with a default and a suffix", "compose.yml", "services:\n  web: {image: \"node:${NODE:-26.14.0}-bookworm\", restart: always}\n", "", "node:26.15.1-bookworm does not exist"},
		{"build number", "Dockerfile", "FROM eclipse-temurin:21.0.5_11-jre\n", "", "eclipse-temurin:21.0.9_11-jre has the build number of the old version"},
		{"build number that fits by chance", "Dockerfile", "FROM eclipse-temurin:17.0.9_9\n", "FROM eclipse-temurin:17.0.11_9\n", ""},
		{"nvmrc without a final newline", ".nvmrc", "v26.14.0", "v26.15.1", ""},
		{"windows line endings", ".tool-versions", "nodejs 26.14.0\r\nterraform 1.0\r\n", "nodejs 26.15.1\r\nterraform 1.0\r\n", ""},
		{"two stages", "Dockerfile", "FROM node:26.14.0 AS build\nRUN make\nFROM node:26.14.0-slim\n", "FROM node:26.15.1 AS build\nRUN make\nFROM node:26.15.1-slim\n", ""},
		{"two stages with one argument", "Dockerfile", "ARG NODE=26.14.0\nFROM node:${NODE} AS build\nFROM node:${NODE}-slim\n", "ARG NODE=26.15.1\nFROM node:${NODE} AS build\nFROM node:${NODE}-slim\n", ""},
		{"two services", "compose.yml", "services:\n  a:\n    image: node:26.14.0\n  b:\n    image: node:26.14.0\n", "services:\n  a:\n    image: node:26.15.1\n  b:\n    image: node:26.15.1\n", ""},
		{"two release lines", "compose.yml", "services:\n  old:\n    image: postgres:13.10\n  new:\n    image: postgres:15.3-alpine\n", "services:\n  old:\n    image: postgres:13.21\n  new:\n    image: postgres:15.13-alpine\n", ""},
		{"two release lines in stages", "Dockerfile", "FROM node:26.14.0 AS build\nFROM node:24.1.0\n", "FROM node:26.15.1 AS build\nFROM node:24.5.1\n", ""},
		{"requirement for two systems", "requirements.txt", "requests==2.31.0 ; os_name == 'nt'\nrequests==2.31.0 ; os_name != 'nt'\n", "requests==2.33.0 ; os_name == 'nt'\nrequests==2.33.0 ; os_name != 'nt'\n", ""},
		{"requirement", "requirements.txt", "requests[socks]==2.31.0 ; python_version > '3' # keep\n", "requests[socks]==2.33.0 ; python_version > '3' # keep\n", ""},
		{"requirement with a hash", "requirements.txt", "requests==2.31.0 --hash=sha256:aa\n", "", "pinned by hash"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			write(t, dir, tt.file, tt.before)
			fixer := &Fixer{Runner: &fakeTools{}, Images: images, Scan: vulnerable(map[string]string{"node": "24.5.1 26.15.1", "postgresql": "13.21 15.13", "java": "17.0.11 21.0.9", "requests": "2.33.0"})}
			outcome := apply(t, fixer, dir)
			if tt.detail != "" {
				if outcome.Status != StatusFailed || !strings.Contains(outcome.Detail, tt.detail) || read(t, dir, tt.file) != tt.before {
					t.Errorf("outcome = %+v, file = %q", outcome, read(t, dir, tt.file))
				}
				return
			}
			if got := read(t, dir, tt.file); got != tt.after || outcome.Status != StatusFixed {
				t.Errorf("status %s %s, file:\n%q\nwant\n%q", outcome.Status, outcome.Detail, got, tt.after)
			}
		})
	}
}

func TestPlansGroupAndSkip(t *testing.T) {
	t.Parallel()
	finding := func(kind model.Kind, name, version, path, id, fixed string) model.Finding {
		return model.Finding{Component: model.Component{Kind: kind, Ecosystem: "npm", Name: name, Version: version, Path: path}, Advisory: model.Advisory{ID: id}, FixedVersion: fixed}
	}
	plans := Plans([]model.Finding{
		finding(model.KindPackage, "b", "1.0.0", "x/package-lock.json", "1", "1.2.0"),
		finding(model.KindPackage, "a", "1.0.0", "package-lock.json", "2", ""),
		finding(model.KindOS, "openssl", "3.0", "lib/apk/db/installed", "3", "3.1"),
		finding(model.KindPackage, "b", "1.0.0", "x/package-lock.json", "4", "2.0.0"),
		finding(model.KindPackage, "b", "0.9.0", "y/package-lock.json", "1", "1.2.0"),
	})
	if len(plans) != 1 || len(plans[0].Targets) != 2 {
		t.Fatalf("plans = %+v", plans)
	}
	plan := plans[0]
	if plan.Targets[0].To != "2.0.0" || plan.Targets[1].To != "1.2.0" || plan.To() != "2.0.0" {
		t.Errorf("plan = %+v", plan)
	}
	now := scan.Result{Findings: []model.Finding{
		finding(model.KindPackage, "b", "1.1.0", "x/package-lock.json", "4", "2.0.0"),
		finding(model.KindPackage, "b", "1.1.0", "x/package-lock.json", "1", "1.2.0"),
		finding(model.KindPackage, "b", "3.0.0", "x/package-lock.json", "1", ""),
		finding(model.KindPackage, "b", "0.9.0", "y/package-lock.json", "1", "1.2.0"),
		finding(model.KindPackage, "b", "0.8.0", "x/package-lock.json", "of another plan", "9.0.0"),
	}}
	wanted := newRequest("", plan, "x/package-lock.json", now)
	if len(wanted.changes) != 1 || wanted.changes[0].Version != "1.1.0" || wanted.changes[0].to != "2.0.0" {
		t.Errorf("changes = %+v", wanted.changes)
	}
	for versions, want := range map[string]bool{"": false, "1.9.0": false, "0.9.9,1.2.0": false, "1.2.0,3.0.0": true} {
		if got := plan.CrossesMajor(strings.Split(versions, ",")); versions != "" && got != want {
			t.Errorf("CrossesMajor(%s) = %v", versions, got)
		}
	}
}

func TestInstalledVersions(t *testing.T) {
	t.Parallel()
	found := func(versions ...string) scan.Result {
		result := scan.Result{Found: []model.Component{
			{Ecosystem: "npm", Name: "b", Version: "9.0.0", Path: "other/package-lock.json"},
			{Ecosystem: "npm", Name: "c", Version: "9.0.0", Path: "package-lock.json"},
		}}
		for _, value := range versions {
			result.Found = append(result.Found, model.Component{Ecosystem: "npm", Name: "b", Version: value, Path: "package-lock.json"})
		}
		return result
	}
	plan := Plan{Ecosystem: "npm", Name: "b"}
	for _, tt := range []struct {
		name   string
		before scan.Result
		after  scan.Result
		want   string
	}{
		{"newer than needed", found("1.0.0"), found("1.10.0"), "1.10.0"},
		{"one of two", found("1.0.0", "2.0.0"), found("1.2.0", "2.0.0"), "1.2.0"},
		{"several", found("1.0.0"), found("1.10.0", "1.9.0"), "1.9.0, 1.10.0"},
		{"only removed", found("1.0.0", "2.0.0"), found("2.0.0"), "2.0.0"},
		{"unknown", scan.Result{}, scan.Result{}, "1.2.0"},
	} {
		outcome := Outcome{Installed: newVersions(plan, tt.before, tt.after, "package-lock.json")}
		plan := plan
		plan.Findings = []model.Finding{{FixedVersion: "1.2.0"}}
		if got := outcome.Version(plan); got != tt.want {
			t.Errorf("%s: %q, want %q", tt.name, got, tt.want)
		}
	}
}

func FuzzReferences(f *testing.F) {
	f.Add("ARG NODE=26.14.0 A='x'\nFROM --platform=$A node:${NODE}-alpine AS a\nFROM \\\n \"node:${X:-1}\"\n")
	f.Add("services:\n  web: {image: \"${A:-${B:-1}}\"}\n  api:\n    image: node:$\n")
	f.Fuzz(func(t *testing.T, text string) {
		for _, reference := range references(strings.SplitAfter(text, "\n")) {
			if !strings.Contains(text, "$") && !strings.Contains(text, reference) {
				t.Errorf("reference = %q", reference)
			}
		}
	})
}

func TestReplaceVersion(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]string{
		"node:1.2-alpine": "node:9.9-alpine", "1.2.3 11.2 1.2": "1.2.3 11.2 9.9", "v1.2": "v9.9", "3.1.2": "", "1.2.x": "9.9.x", "1.20": "",
	} {
		got, ok := replaceVersion(text, "1.2", "9.9")
		if ok != (want != "") || ok && got != want {
			t.Errorf("replaceVersion(%q) = %q, %v, want %q", text, got, ok, want)
		}
	}
}
