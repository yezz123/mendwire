package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/execx"
)

// fakeTrivy also replaces docker. Its Trivy reads the lockfile that is mounted
// at /src, and reports CVE-2026-1 for as long as left-pad is at 1.0.0.
type fakeTrivy struct {
	fakeNPM
	missing bool
	// fails is a word in the docker command that fails, such as "fs".
	fails            string
	downloads, scans *atomic.Int32
}

func newFakeTrivy() *fakeTrivy {
	return &fakeTrivy{downloads: new(atomic.Int32), scans: new(atomic.Int32)}
}

func (f *fakeTrivy) Available(name string) bool { return name != "docker" || !f.missing }

func (f *fakeTrivy) Run(ctx context.Context, command execx.Command) (string, error) {
	if command.Name != "docker" {
		return f.fakeNPM.Run(ctx, command)
	}
	if f.fails != "" && slices.Contains(command.Args, f.fails) {
		return "FATAL", errors.New("docker: exit status 1")
	}
	if slices.Contains(command.Args, "--download-db-only") {
		f.downloads.Add(1)
	}
	if !slices.Contains(command.Args, "fs") {
		return "", nil
	}
	f.scans.Add(1)
	var src, out string
	for _, arg := range command.Args {
		if folder, mounted := strings.CutSuffix(arg, ":/src:ro"); mounted {
			src = folder
		}
		if folder, mounted := strings.CutSuffix(arg, ":/out"); mounted {
			out = folder
		}
	}
	report := `{"SchemaVersion":2}`
	if lock, _ := os.ReadFile(filepath.Join(src, "package-lock.json")); string(lock) == lockfile("1.0.0") {
		report = `{"SchemaVersion":2,"Results":[{"Target":"package-lock.json","Class":"lang-pkgs","Type":"npm","Vulnerabilities":[
			{"VulnerabilityID":"CVE-2026-1","VendorIDs":["GHSA-1"],"PkgName":"left-pad","InstalledVersion":"1.0.0","FixedVersion":"1.0.1","Severity":"HIGH"}]}]}`
	}
	return "", os.WriteFile(filepath.Join(out, "trivy.json"), []byte(report), 0o600)
}

func TestCheckRunsTrivy(t *testing.T) {
	t.Parallel()
	vulnerable, clean := lockfile("1.0.0"), lockfile("1.0.1")
	other := "version: 1\ntrivy: {enabled: true, image: \"evil.test/trivy@sha256:" + strings.Repeat("0", 64) + "\"}\n"
	tests := []struct {
		name   string
		files  map[string]string
		args   []string
		change func(*fakeTrivy)
		want   int
		text   string
	}{
		{"merged", map[string]string{"package-lock.json": vulnerable}, []string{"--trivy", "--format", "json"}, nil, ExitFindings, `"osv",` + "\n" + `          "trivy"`},
		{"clean", map[string]string{"package-lock.json": clean}, []string{"--trivy"}, nil, ExitOK, "No known vulnerabilities"},
		{"scan fails", map[string]string{"package-lock.json": clean}, []string{"--trivy"}, func(f *fakeTrivy) { f.fails = "fs" }, ExitError, "the check is incomplete: trivy: the scan failed (docker: exit status 1)"},
		{"a project cannot turn it on", map[string]string{"package-lock.json": clean, "mendwire.yml": "version: 1\ntrivy: {enabled: true}\n"}, nil, func(f *fakeTrivy) { f.missing = true }, ExitOK, "No known vulnerabilities"},
		{"no docker", map[string]string{"package-lock.json": clean}, []string{"--trivy"}, func(f *fakeTrivy) { f.missing = true }, ExitError, "the check is incomplete: trivy: docker is not installed"},
		{"no database", map[string]string{"package-lock.json": clean}, []string{"--trivy"}, func(f *fakeTrivy) { f.fails = "--download-db-only" }, ExitError, "trivy: could not download the vulnerability database"},
		{"nothing that Mendwire reads", map[string]string{"pom.xml": "<project/>"}, []string{"--trivy"}, func(f *fakeTrivy) { f.fails = "fs" }, ExitError, "trivy: the scan failed"},
		{"image from the project", map[string]string{"package-lock.json": clean, "mendwire.yml": other}, []string{"--trivy"}, nil, ExitError, "names another Trivy image"},
		{"with a report", map[string]string{"package-lock.json": clean}, []string{"--trivy", "--trivy-report", "trivy.json"}, nil, ExitError, "either --trivy or --trivy-report"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var stdout, stderr bytes.Buffer
			app := newApp(t, &stdout, &stderr)
			docker := newFakeTrivy()
			if tt.change != nil {
				tt.change(docker)
			}
			app.Runner, app.CacheDir = docker, t.TempDir()
			got := app.Run(context.Background(), append([]string{"check", project(t, tt.files)}, tt.args...))
			text := stdout.String() + stderr.String()
			if got != tt.want || !strings.Contains(text, tt.text) {
				t.Errorf("exit %d, want %d with %q in:\n%s", got, tt.want, tt.text, text)
			}
			if tt.want == ExitError && (strings.Contains(text, "No known vulnerabilities") || docker.scans.Load() > 1) {
				t.Errorf("a check without Trivy's answer must not look clean:\n%s", text)
			}
		})
	}

	var stdout, stderr bytes.Buffer
	app := newApp(t, &stdout, &stderr)
	if got := app.Run(context.Background(), []string{"check", "--rootfs", t.TempDir(), "--trivy"}); got != ExitError || !strings.Contains(stderr.String(), "cannot be used with --rootfs") {
		t.Errorf("--rootfs with --trivy: exit %d\n%s", got, stderr.String())
	}
}

func TestTrivyIsFoundThroughTheUsersDocker(t *testing.T) {
	t.Parallel()
	app := &App{CacheDir: "/cache", Getenv: func(name string) string {
		return map[string]string{"DOCKER_HOST": "unix:///run/user/1000/docker.sock", "GITHUB_TOKEN": "secret"}[name]
	}}
	trivy := app.trivy(config.DefaultTrivyImage)
	if !slices.Equal(trivy.Env, []string{"DOCKER_HOST=unix:///run/user/1000/docker.sock"}) || trivy.CacheDir != filepath.Join("/cache", "mendwire", "trivy") {
		t.Errorf("env = %v, cache = %q", trivy.Env, trivy.CacheDir)
	}
}

func TestRunChecksWithTrivy(t *testing.T) {
	t.Parallel()
	settings := func(t *testing.T) string {
		return filepath.Join(project(t, map[string]string{
			"mendwire.yml": "version: 1\nmode: pull-request\nsources: {vendor: false}\ntrivy: {enabled: true}\nrepositories:\n  - name: acme/web\n    test: [\"grep -q 1.0.1 package-lock.json\"]\n",
		}), "mendwire.yml")
	}

	var stdout, stderr bytes.Buffer
	app := newApp(t, &stdout, &stderr)
	docker := newFakeTrivy()
	app.Runner, app.CacheDir = docker, t.TempDir()
	app.Endpoints.Clone = origin(t) + "/"
	results := filepath.Join(t.TempDir(), "results")
	if got := app.Run(context.Background(), []string{"run", "-c", settings(t), "-o", results}); got != ExitOK || !strings.Contains(stdout.String(), "| `left-pad` | `1.0.1` | fixed | passed |") {
		t.Fatalf("run: exit %d\n%s%s", got, stdout.String(), stderr.String())
	}
	saved, err := os.ReadFile(filepath.Join(results, "result.json"))
	if err != nil || !strings.Contains(string(saved), `"trivy"`) {
		t.Errorf("the saved findings do not name Trivy: %v\n%s", err, saved)
	}
	// The scan after the update asks Trivy again: its first report still names
	// the old version, which would make the update look like it did nothing.
	if downloads, scans := docker.downloads.Load(), docker.scans.Load(); downloads != 1 || scans < 2 {
		t.Errorf("%d downloads and %d scans; want one download, and a scan before and after the update", downloads, scans)
	}

	stdout.Reset()
	stderr.Reset()
	app = newApp(t, &stdout, &stderr)
	docker = newFakeTrivy()
	docker.fails = "--download-db-only"
	app.Runner, app.CacheDir = docker, t.TempDir()
	app.Endpoints.Clone = origin(t) + "/"
	got := app.Run(context.Background(), []string{"run", "-c", settings(t), "-o", filepath.Join(t.TempDir(), "results")})
	text := stdout.String() + stderr.String()
	if got != ExitError || !strings.Contains(text, "could not fully check: acme/web") || !strings.Contains(text, "trivy: could not download the vulnerability database") {
		t.Errorf("run without the database: exit %d\n%s", got, text)
	}
	if strings.Contains(text, "| fixed |") || docker.scans.Load() != 0 {
		t.Errorf("an incomplete scan must not lead to an update:\n%s", text)
	}
}
