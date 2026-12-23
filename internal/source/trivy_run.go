package source

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/yezz123/mendwire/internal/execx"
)

const (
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

	prepared once
}

// Name implements Reporter.
func (*TrivyScanner) Name() string { return "trivy" }

// Report implements Reporter.
func (t *TrivyScanner) Report(ctx context.Context, dir string) (Source, error) {
	if err := t.prepared.do(ctx, t.fetch); err != nil {
		return nil, err
	}
	data, err := t.container().scan(ctx, dir, trivyReportName, trivyScanTimeout, []string{"-v", t.CacheDir + ":/cache:ro"},
		"fs", "--cache-dir", "/cache", "--skip-db-update", "--offline-scan", "--scanners", "vuln", "--include-dev-deps",
		"--format", "json", "--output", reportMount+"/"+trivyReportName, "--no-progress", projectMount)
	if err != nil {
		return nil, err
	}
	report, err := NewTrivy(data)
	if err != nil {
		return nil, err
	}
	return report, nil
}

func (t *TrivyScanner) container() container {
	return container{tool: "Trivy", runner: t.Runner, image: t.Image, env: t.Env, log: t.Log}
}

// fetch gets the image and the database before the first scan.
func (t *TrivyScanner) fetch(ctx context.Context) error {
	if t.CacheDir == "" {
		return errors.New("there is no folder to keep the vulnerability database in")
	}
	trivy := t.container()
	if err := trivy.pull(ctx); err != nil {
		return err
	}
	if err := os.MkdirAll(t.CacheDir, 0o700); err != nil {
		return fmt.Errorf("make the folder for the vulnerability database: %w", err)
	}
	download := trivy.command(trivyDownloadTimeout, []string{"-v", t.CacheDir + ":/cache"}, "image", "--cache-dir", "/cache", "--download-db-only", "--no-progress")
	return trivy.run(ctx, download, "could not download the vulnerability database")
}
