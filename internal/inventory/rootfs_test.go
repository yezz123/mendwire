package inventory

import (
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/model"
)

func TestRootFSReadsInstalledSoftware(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeFile(t, dir, "etc/os-release", "ID=alpine\nVERSION_ID=3.25.1\n")
	writeFile(t, dir, "lib/apk/db/installed", "P:libssl3\nV:3.5.0-r0\no:openssl\nF:usr/lib\n\nP:libcrypto3\nV:3.5.0-r0\no:openssl\n\nP:busybox\nV:1.37.0-r9\n\n")
	writeFile(t, dir, "usr/local/include/node/node_version.h", "#define NODE_MAJOR_VERSION 26\n#define NODE_MINOR_VERSION 14\n#define NODE_PATCH_VERSION 0\n")
	writeFile(t, dir, "usr/lib/python3/site-packages/Pillow-11.3.0.dist-info/METADATA", "Metadata-Version: 2.4\nName: Pillow\nVersion: 11.3.0\n\nVersion: not a header\n")
	writeFile(t, dir, "app/node_modules/@scope/lib/package.json", `{"name":"@scope/lib","version":"1.0.0"}`)
	writeFile(t, dir, "app/node_modules/lib/test/package.json", `{"name":"fixture","version":"9.9.9"}`)
	writeFile(t, dir, "opt/java/release", "IMPLEMENTOR=\"x\"\nJAVA_VERSION=\"21.0.5\"\n")
	writeFile(t, dir, "proc/node_modules/x/package.json", `{"name":"x","version":"1.0.0"}`)

	result, err := RootFS(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Problems) != 0 {
		t.Errorf("problems = %v", result.Problems)
	}
	want := []string{"@scope/lib@1.0.0", "busybox@1.37.0-r9", "java@21.0.5", "node@26.14.0", "openssl@3.5.0-r0", "pillow@11.3.0"}
	if got := describe(result.Components); !slices.Equal(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
	for _, component := range result.Components {
		if component.Kind == model.KindOS && component.Ecosystem != "Alpine:v3.25" {
			t.Errorf("%s has ecosystem %q", component, component.Ecosystem)
		}
	}
}

func TestRootFSReadsDebian(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeFile(t, dir, "usr/lib/os-release", "ID=debian\nVERSION_ID=\"13\"\n")
	writeFile(t, dir, "var/lib/dpkg/status", strings.Join([]string{
		"Package: libssl3t64\nStatus: install ok installed\nSource: openssl\nVersion: 3.5.1-1\nDescription: x\n Version: 9\n",
		"Package: libc-bin\nStatus: install ok installed\nSource: glibc (2.41-12)\nVersion: 2.41-12+b1\n",
		"Package: removed\nStatus: deinstall ok config-files\nVersion: 1.0\n",
	}, "\n"))
	writeFile(t, dir, "var/lib/dpkg/status.d/tzdata", "Package: tzdata\nVersion: 2026a-1\n")
	writeFile(t, dir, "var/lib/dpkg/status.d/tzdata.md5sums", "abc  usr/share\n")
	result, err := RootFS(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"glibc@2.41-12", "openssl@3.5.1-1", "tzdata@2026a-1"}
	if got := describe(result.Components); !slices.Equal(got, want) || result.Components[0].Ecosystem != "Debian:13" {
		t.Errorf("got %v in %q, want %v", got, result.Components[0].Ecosystem, want)
	}
}

func TestRootFSReportsUnsupportedSystems(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeFile(t, dir, "etc/os-release", "ID=alpine\nVERSION_ID=3.26.0_alpha20260805\nPRETTY_NAME=\"Alpine Linux edge\"\n")
	writeFile(t, dir, "lib/apk/db/installed", "P:busybox\nV:1.0-r0\n")
	writeFile(t, dir, "var/lib/rpm/rpmdb.sqlite", "x")
	result, err := RootFS(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Problems) != 2 || len(result.Components) != 0 {
		t.Errorf("problems = %v, components = %v", result.Problems, result.Components)
	}
}

func TestRootFSReadsGoBinaries(t *testing.T) {
	t.Parallel()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if info, ok := debug.ReadBuildInfo(); !ok || info.GoVersion == "" {
		t.Skip("the test binary has no build information")
	}
	data, err := os.ReadFile(executable)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "app")
	if err := os.WriteFile(target, data, 0o755); err != nil {
		t.Fatal(err)
	}
	result, err := RootFS(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := describe(result.Components); !slices.ContainsFunc(got, func(text string) bool { return strings.Contains(text, "go@1.") }) {
		t.Errorf("no Go runtime found in %v", got)
	}
}

func TestDistribution(t *testing.T) {
	t.Parallel()
	for release, want := range map[[2]string]string{
		{"alpine", "3.25.1"}: "Alpine:v3.25", {"alpine", "3.25.0_rc2"}: "Alpine:v3.25", {"alpine", "3.26.0_alpha20260805"}: "", {"alpine", "edge"}: "",
		{"debian", "13"}: "Debian:13", {"debian", ""}: "",
		{"ubuntu", "24.04"}: "Ubuntu:24.04:LTS", {"ubuntu", "25.04"}: "Ubuntu:25.04", {"ubuntu", "24.10"}: "Ubuntu:24.10",
		{"wolfi", "2023"}: "Wolfi", {"fedora", "43"}: "",
	} {
		if got := distribution(map[string]string{"ID": release[0], "VERSION_ID": release[1]}); got != want {
			t.Errorf("distribution(%v) = %q, want %q", release, got, want)
		}
	}
}

func TestFindInStreamAcrossChunks(t *testing.T) {
	t.Parallel()
	text := strings.Repeat("x", 1<<20-10) + "node-v26.14.0-headers.tar.gz" + strings.Repeat("y", 100)
	got, err := findInStream(strings.NewReader(text), nodeInBinary, 128)
	if err != nil || got != "26.14.0" {
		t.Errorf("findInStream = %q, %v", got, err)
	}
}
