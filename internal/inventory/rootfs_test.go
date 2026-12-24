package inventory

import (
	"bytes"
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
	writeFile(t, dir, "app/node_modules/@scope/lib/package.json", `{"name":"@scope/lib","version":"1.0.0","Version":"9.9.9"}`)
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

// TestRootFSFindsRuntimes looks for what each runtime leaves in an image.
func TestRootFSFindsRuntimes(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, file, text string
		want             []string
	}{
		{
			"node header", "usr/local/include/node/node_version.h",
			"#define NODE_MAJOR_VERSION 26\n#define NODE_MINOR_VERSION 14\n#define NODE_PATCH_VERSION 0\n",
			[]string{"node@26.14.0"},
		},
		{"node header without a patch version", "usr/include/node/node_version.h", "#define NODE_MAJOR_VERSION 26\n#define NODE_MINOR_VERSION 14\n", nil},
		{"node binary", "usr/bin/node", "\x7fELF\x00https://nodejs.org/download/release/v26.14.0/node-v26.14.0-headers.tar.gz\x00", []string{"node@26.14.0"}},
		{"another program named node", "usr/bin/node", "#!/bin/sh\n", nil},
		{"python header", "usr/local/include/python3.14/patchlevel.h", "#define PY_VERSION      \t\"3.14.2\"\n", []string{"python@3.14.2"}},
		{"python header after a release", "usr/include/python3.13/patchlevel.h", "#define PY_VERSION \"3.13.5+\"\n", []string{"python@3.13.5"}},
		{"php header", "usr/local/include/php/main/php_version.h", "#define PHP_VERSION \"8.5.1\"\n#define PHP_VERSION_ID 80501\n", []string{"php@8.5.1"}},
		{"java release", "opt/java/openjdk/release", "IMPLEMENTOR=\"x\"\nJAVA_VERSION=\"21.0.5\"\n", []string{"java@21.0.5"}},
		{"java release without an update", "opt/java/openjdk/release", "JAVA_VERSION=\"17\"\n", []string{"java@17"}},
		{"another release", "opt/app/release", "2026-08-05\n", nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			writeFile(t, dir, tt.file, tt.text)
			if err := os.Chmod(filepath.Join(dir, tt.file), 0o755); err != nil {
				t.Fatal(err)
			}
			result, err := RootFS(dir)
			if err != nil || len(result.Problems) > 0 {
				t.Fatal(err, result.Problems)
			}
			if got := describe(result.Components); !slices.Equal(got, tt.want) {
				t.Errorf("got  %v\nwant %v", got, tt.want)
			}
		})
	}
}

func TestRootFSReadsVariables(t *testing.T) {
	for name := range versionVariables {
		t.Setenv(name, "")
	}
	t.Setenv("NODE_VERSION", "26.14.0")
	t.Setenv("PYTHON_VERSION", "3.14")
	t.Setenv("PHP_VERSION", "latest")
	for _, tt := range []struct {
		name      string
		installed []model.Component
		want      []string
	}{
		{"nothing installed", nil, []string{"node@26.14.0", "~python@3.14"}},
		{"python installed", []model.Component{runtime("python", "3.14.2", "patchlevel.h", 0, 3)}, []string{"node@26.14.0", "python@3.14.2"}},
		{"a package named node", []model.Component{{Kind: model.KindPackage, Name: "node", Version: "1.0.0"}}, []string{"node@1.0.0", "node@26.14.0", "~python@3.14"}},
	} {
		result := Result{Components: tt.installed}
		result.readEnvironment()
		if got := describe(result.Components); !slices.Equal(got, tt.want) {
			t.Errorf("%s: got  %v\nwant %v", tt.name, got, tt.want)
		}
	}
}

func TestRootFSReportsWhatItCouldNotRead(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeFile(t, dir, "lib/apk/db/installed/x", "a folder in place of the list")
	writeFile(t, dir, "var/lib/dpkg/status/x", "a folder in place of the list")
	writeFile(t, dir, "app/node_modules/a/package.json", `{"name":"a","version":"1.0.0"}`)
	writeFile(t, dir, "app/node_modules/b/package.json", `{"name":"b","version":"1.0.0"}`)
	writeFile(t, dir, "root/node_modules/c/package.json", `{"name":"c","version":"1.0.0"}`)
	lock(t, filepath.Join(dir, "app/node_modules/b/package.json"))
	lock(t, filepath.Join(dir, "root"))
	result, err := RootFS(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"1 paths could not be read; run the check as root to include them",
		"app/node_modules/b/package.json: permission denied",
		"lib/apk/db/installed: is a directory",
		"var/lib/dpkg/status: is a directory",
	}
	if !slices.Equal(result.Problems, want) {
		t.Errorf("got  %q\nwant %q", result.Problems, want)
	}
	if got := describe(result.Components); !slices.Equal(got, []string{"a@1.0.0"}) {
		t.Errorf("components = %v", got)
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
	info, ok := debug.ReadBuildInfo()
	if !ok || len(info.Deps) < 2 {
		t.Skip("the test binary does not list its modules")
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(executable)
	if err != nil {
		t.Fatal(err)
	}
	// The first module gets a replacement in place of its checksum.
	first, second := info.Deps[0], info.Deps[1]
	replacement := "\n=>\texample.test/fork\tv1.9.0\t"
	replacement += strings.Repeat("x", len("\t"+first.Sum)-len(replacement))
	line := "dep\t" + first.Path + "\t" + first.Version
	data = bytes.ReplaceAll(data, []byte(line+"\t"+first.Sum), []byte(line+replacement))

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "app"), data, 0o755); err != nil {
		t.Fatal(err)
	}
	result, err := RootFS(dir)
	if err != nil {
		t.Fatal(err)
	}
	got := describe(result.Components)
	for want, found := range map[string]bool{
		"go@" + strings.TrimPrefix(info.GoVersion, "go"):            true,
		"example.test/fork@1.9.0":                                   true,
		first.Path + "@" + strings.TrimPrefix(first.Version, "v"):   false,
		second.Path + "@" + strings.TrimPrefix(second.Version, "v"): true,
	} {
		if slices.Contains(got, want) != found {
			t.Errorf("found %s = %v, want %v in %v", want, !found, found, got)
		}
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
