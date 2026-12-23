package source

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/execx"
)

// fakeDocker stands in for docker. Its Trivy writes the report into the folder
// that is mounted at /out.
type fakeDocker struct {
	missing bool
	// fails names the step that fails: version, inspect, pull, download or fs.
	fails string
	// write replaces how the scan leaves its report.
	write func(out string) error

	mu  sync.Mutex
	got [][]string
}

func (f *fakeDocker) Available(string) bool { return !f.missing }

func (f *fakeDocker) Run(_ context.Context, command execx.Command) (string, error) {
	f.mu.Lock()
	f.got = append(f.got, append([]string{command.Name}, command.Args...))
	f.mu.Unlock()
	step := command.Args[0]
	switch {
	case step == "image":
		step = "inspect"
	case slices.Contains(command.Args, "--download-db-only"):
		step = "download"
	case slices.Contains(command.Args, "fs"):
		step = "fs"
	}
	if step == f.fails {
		return "FATAL <!-- text that nobody here wrote -->", errors.New("docker: exit status 1")
	}
	if step != "fs" {
		return "", nil
	}
	out := ""
	for _, arg := range command.Args {
		if folder, mounted := strings.CutSuffix(arg, ":/out"); mounted {
			out = folder
		}
	}
	if f.write != nil {
		return "", f.write(out)
	}
	return "", os.WriteFile(filepath.Join(out, trivyReportName), []byte(trivyReport), 0o600)
}

// steps returns the docker commands that ran, each as one line.
func (f *fakeDocker) steps() []string {
	var lines []string
	for _, args := range f.got {
		lines = append(lines, strings.Join(args, " "))
	}
	return lines
}

func scanner(t *testing.T, docker *fakeDocker) *TrivyScanner {
	t.Helper()
	return &TrivyScanner{Runner: docker, Image: config.DefaultTrivyImage, CacheDir: filepath.Join(t.TempDir(), "cache")}
}

func TestTrivyScannerRunsTrivyLockedDown(t *testing.T) {
	t.Parallel()
	docker := &fakeDocker{fails: "inspect"} // the image is not here yet
	trivy := scanner(t, docker)
	project := t.TempDir()
	first, err := trivy.Report(t.Context(), project)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := trivy.Report(t.Context(), project); err != nil { // as after an update
		t.Fatal(err)
	}

	found, err := first.Find(t.Context(), nil)
	if err != nil || len(found.Matches) != 6 || first.Name() != "trivy" {
		t.Errorf("%d matches from %s, error %v; want the 6 of the report", len(found.Matches), first.Name(), err)
	}
	out := ""
	for _, arg := range docker.got[4] {
		if folder, mounted := strings.CutSuffix(arg, ":/out"); mounted {
			out = folder
		}
	}
	if _, err := os.Stat(out); out == "" || !errors.Is(err, os.ErrNotExist) || strings.HasPrefix(out, project) {
		t.Errorf("the report folder %q must be outside the project and gone afterwards: %v", out, err)
	}

	image := config.DefaultTrivyImage
	locked := fmt.Sprintf("docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp --user %d:%d ", os.Getuid(), os.Getgid())
	scan := locked + "--network none -v " + trivy.CacheDir + ":/cache:ro -v " + project + ":/src:ro -v %s:/out " + image +
		" fs --cache-dir /cache --skip-db-update --offline-scan --scanners vuln --include-dev-deps --format json --output /out/trivy.json --no-progress /src"
	want := []string{
		"docker version --format {{.Server.Version}}",
		"docker image inspect --format {{.Id}} " + image,
		"docker pull --quiet " + image,
		locked + "-v " + trivy.CacheDir + ":/cache " + image + " image --cache-dir /cache --download-db-only --no-progress",
		fmt.Sprintf(scan, out),
	}
	got := docker.steps()
	if len(got) != 6 || !slices.Equal(got[:5], want) {
		t.Errorf("docker ran:\n%s\nwant these, and one more scan:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if len(got) == 6 && (!strings.Contains(got[5], " fs ") || got[5] == got[4]) {
		t.Errorf("the second scan must run Trivy again, with a folder of its own: %s", got[5])
	}
}

func TestTrivyScannerNeverPassesAFailureForNothingFound(t *testing.T) {
	t.Parallel()
	report := func(text string) func(string) error {
		return func(out string) error { return os.WriteFile(filepath.Join(out, trivyReportName), []byte(text), 0o600) }
	}
	tests := []struct {
		name   string
		docker *fakeDocker
		change func(*TrivyScanner)
		want   string
	}{
		{"no docker", &fakeDocker{missing: true}, nil, "docker is not installed"},
		{"docker is stopped", &fakeDocker{fails: "version"}, nil, "Docker does not answer; is it running? (docker: exit status 1)"},
		{"no image", &fakeDocker{fails: "inspect,pull"}, nil, "could not pull the image " + config.DefaultTrivyImage},
		{"no database", &fakeDocker{fails: "download"}, nil, "could not download the vulnerability database (docker: exit status 1)"},
		{"scan fails", &fakeDocker{fails: "fs"}, nil, "the scan failed (docker: exit status 1)"},
		{"no report", &fakeDocker{write: func(string) error { return nil }}, nil, "wrote no report"},
		{"report is a link", &fakeDocker{write: func(out string) error { return os.Symlink("/etc/hosts", filepath.Join(out, trivyReportName)) }}, nil, "not a plain file"},
		{"report is too large", &fakeDocker{write: report(strings.Repeat(" ", MaxReportSize+1))}, nil, "larger than 64 MB"},
		{"report is not JSON", &fakeDocker{write: report("<html>")}, nil, "read the Trivy report"},
		{"report is empty", &fakeDocker{write: report("")}, nil, "read the Trivy report"},
		{"old schema", &fakeDocker{write: report(`{"SchemaVersion":1}`)}, nil, "only version 2 is understood"},
		{"image without a digest", &fakeDocker{}, func(t *TrivyScanner) { t.Image = "ghcr.io/aquasecurity/trivy:0.77.0" }, "has no @sha256: digest"},
		{"nowhere to keep the database", &fakeDocker{}, func(t *TrivyScanner) { t.CacheDir = "" }, "no folder to keep the vulnerability database in"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			trivy := scanner(t, tt.docker)
			if tt.change != nil {
				tt.change(trivy)
			}
			if tt.docker.fails == "inspect,pull" {
				tt.docker.fails = "inspect"
				first := tt.docker.Run
				trivy.Runner = runnerFunc(func(ctx context.Context, command execx.Command) (string, error) {
					if command.Args[0] == "pull" {
						return "denied", errors.New("docker: exit status 1")
					}
					return first(ctx, command)
				})
			}
			found, err := trivy.Report(t.Context(), t.TempDir())
			if err == nil || found != nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("report = %v, error = %v; want an error with %q", found, err, tt.want)
			}
			if strings.Contains(err.Error(), "nobody here wrote") {
				t.Errorf("the error repeats what the tool printed: %v", err)
			}
		})
	}
}

// runnerFunc is a Runner whose docker is installed.
type runnerFunc func(context.Context, execx.Command) (string, error)

func (runnerFunc) Available(string) bool { return true }

func (f runnerFunc) Run(ctx context.Context, command execx.Command) (string, error) {
	return f(ctx, command)
}

func TestTrivyScannerPreparesOnce(t *testing.T) {
	t.Parallel()
	count := func(docker *fakeDocker, word string) int {
		return len(slices.DeleteFunc(docker.steps(), func(step string) bool { return !strings.Contains(step, word) }))
	}

	docker := &fakeDocker{}
	trivy := scanner(t, docker)
	var wait sync.WaitGroup
	for range 4 { // repositories are checked at the same time
		wait.Go(func() {
			if _, err := trivy.Report(t.Context(), t.TempDir()); err != nil {
				t.Error(err)
			}
		})
	}
	wait.Wait()
	if downloads, scans, pulls := count(docker, "--download-db-only"), count(docker, " fs "), count(docker, "docker pull"); downloads != 1 || scans != 4 || pulls != 0 {
		t.Errorf("%d downloads, %d scans, %d pulls; want 1, 4 and 0, because the image is here", downloads, scans, pulls)
	}

	docker = &fakeDocker{fails: "download"}
	trivy = scanner(t, docker)
	for range 3 {
		if _, err := trivy.Report(t.Context(), t.TempDir()); err == nil || !strings.Contains(err.Error(), "vulnerability database") {
			t.Errorf("error = %v; every scan must report the failed download", err)
		}
	}
	if downloads, scans := count(docker, "--download-db-only"), count(docker, " fs "); downloads != 1 || scans != 0 {
		t.Errorf("%d downloads and %d scans after a failed download; want 1 and 0", downloads, scans)
	}

	stopped, stop := context.WithCancel(t.Context())
	stop()
	trivy = scanner(t, &fakeDocker{})
	if _, err := trivy.Report(stopped, t.TempDir()); !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want the cancellation", err)
	}
	if _, err := trivy.Report(t.Context(), t.TempDir()); err != nil {
		t.Errorf("a stopped run must not count as a failure of Trivy: %v", err)
	}
}
