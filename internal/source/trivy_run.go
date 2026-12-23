package source

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/execx"
)

const (
	trivyPullTimeout     = 10 * time.Minute
	trivyDownloadTimeout = 15 * time.Minute
	trivyScanTimeout     = 10 * time.Minute
	trivyReportName      = "trivy.json"
)

// TrivyScanner runs Trivy in a container and reads its report. The container
// cannot write to its own filesystem and has no capabilities. Only the step
// that downloads the vulnerability database has a network; a scan has none,
// and it reads the project and the database without being able to change them.
//
// The image and the database are fetched once, before the first scan. Every
// later scan, also the one after an update, runs Trivy again and reuses them.
type TrivyScanner struct {
	Runner execx.Runner
	// Image must name its content by digest.
	Image string
	// CacheDir is the folder on this machine that keeps the database.
	CacheDir string
	// Env is added to the environment of docker, such as DOCKER_HOST.
	Env []string
	// Log receives what Docker and Trivy printed when a step fails. That text
	// is untrusted, so it never becomes part of an error.
	Log *slog.Logger

	prepare sync.Mutex
	ready   bool
	failure error
}

// Name implements Reporter.
func (*TrivyScanner) Name() string { return "trivy" }

// Report implements Reporter.
func (t *TrivyScanner) Report(ctx context.Context, dir string) (Source, error) {
	if err := t.prepared(ctx); err != nil {
		return nil, err
	}
	project, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("find the project folder: %w", err)
	}
	// The report gets a new folder outside the project, so that Trivy can write
	// nowhere else and a file in the project cannot pass for the report.
	out, err := os.MkdirTemp("", "mendwire-trivy-")
	if err != nil {
		return nil, fmt.Errorf("make a folder for the report: %w", err)
	}
	defer os.RemoveAll(out)

	scan := t.docker(trivyScanTimeout, []string{"--network", "none", "-v", t.CacheDir + ":/cache:ro", "-v", project + ":/src:ro", "-v", out + ":/out"},
		"fs", "--cache-dir", "/cache", "--skip-db-update", "--offline-scan", "--scanners", "vuln", "--include-dev-deps",
		"--format", "json", "--output", "/out/"+trivyReportName, "--no-progress", "/src")
	if err := t.run(ctx, scan, "the scan failed"); err != nil {
		return nil, err
	}
	report, err := readTrivyReport(out)
	if err != nil {
		return nil, err
	}
	return report, nil
}

// readTrivyReport reads the report from the folder Trivy wrote it to. Trivy
// read a project that nobody here trusts, so a link is not followed out of the
// folder, and only a plain file counts.
func readTrivyReport(dir string) (*Trivy, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open the folder of the report: %w", err)
	}
	defer root.Close()
	info, err := root.Lstat(trivyReportName)
	if errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("wrote no report")
	}
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("the report is not a plain file")
	}
	file, err := root.Open(trivyReportName)
	if err != nil {
		return nil, fmt.Errorf("open the report: %w", err)
	}
	defer file.Close()
	return ReadTrivy(file)
}

// prepared fetches the image and the database before the first scan. A
// failure is kept, so that every scan of the run reports it, and none passes
// for a scan that found nothing.
func (t *TrivyScanner) prepared(ctx context.Context) error {
	t.prepare.Lock()
	defer t.prepare.Unlock()
	if t.ready {
		return t.failure
	}
	err := t.fetch(ctx)
	if ctx.Err() != nil {
		return ctx.Err() // stopped, so the next run may try again
	}
	t.ready, t.failure = true, err
	return err
}

func (t *TrivyScanner) fetch(ctx context.Context) error {
	switch {
	case !config.PinnedImage(t.Image):
		return fmt.Errorf("the image %q has no @sha256: digest", t.Image)
	case t.CacheDir == "":
		return errors.New("there is no folder to keep the vulnerability database in")
	case !t.Runner.Available("docker"):
		return errors.New("docker is not installed, and Trivy only runs in a container")
	}
	if err := os.MkdirAll(t.CacheDir, 0o700); err != nil {
		return fmt.Errorf("make the folder for the vulnerability database: %w", err)
	}
	docker := func(timeout time.Duration, args ...string) execx.Command {
		return execx.Command{Name: "docker", Args: args, Env: t.Env, Timeout: timeout}
	}
	if err := t.run(ctx, docker(time.Minute, "version", "--format", "{{.Server.Version}}"), "Docker does not answer; is it running?"); err != nil {
		return err
	}
	if _, err := t.Runner.Run(ctx, docker(time.Minute, "image", "inspect", "--format", "{{.Id}}", t.Image)); err != nil {
		if err := t.run(ctx, docker(trivyPullTimeout, "pull", "--quiet", t.Image), "could not pull the image "+t.Image); err != nil {
			return err
		}
	}
	download := t.docker(trivyDownloadTimeout, []string{"-v", t.CacheDir + ":/cache"}, "image", "--cache-dir", "/cache", "--download-db-only", "--no-progress")
	return t.run(ctx, download, "could not download the vulnerability database")
}

// docker returns the command that runs Trivy in a container. Trivy runs as the
// user who runs Mendwire: without capabilities, not even root in the container
// may write to a folder that somebody else owns, and the folders for the
// database and the report belong to that user.
func (t *TrivyScanner) docker(timeout time.Duration, options []string, trivy ...string) execx.Command {
	args := []string{"run", "--rm", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--tmpfs", "/tmp"}
	if uid := os.Getuid(); uid >= 0 { // -1 on Windows, where Docker maps the owner itself
		args = append(args, "--user", strconv.Itoa(uid)+":"+strconv.Itoa(os.Getgid()))
	}
	args = append(args, options...)
	args = append(args, t.Image)
	return execx.Command{Name: "docker", Args: append(args, trivy...), Env: t.Env, Timeout: timeout}
}

// run runs one step. Its error says which step failed and how, in words that
// are safe to show anywhere.
func (t *TrivyScanner) run(ctx context.Context, command execx.Command, failed string) error {
	output, err := t.Runner.Run(ctx, command)
	if err == nil {
		return nil
	}
	if t.Log != nil {
		t.Log.Warn("Trivy: "+failed, "error", err, "output", output)
	}
	return fmt.Errorf("%s (%w)", failed, err)
}
