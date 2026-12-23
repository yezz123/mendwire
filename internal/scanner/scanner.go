// Package scanner runs other security tools on a checkout. Each one runs in a
// container that cannot reach the network or change the checkout.
package scanner

import (
	"bytes"
	"context"
	"crypto/rand"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/glob"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/redact"
	"github.com/yezz123/mendwire/internal/source"
)

// Names of the tools.
const (
	Trivy    = "trivy"
	Gitleaks = "gitleaks"
	Zizmor   = "zizmor"
)

const (
	// timeout covers downloading an image the first time.
	timeout         = 10 * time.Minute
	maxReport       = 64 << 20
	checkout, cache = "/src", "/cache" // inside the containers
)

//go:embed Dockerfile
var dockerfile string

var fromLine = regexp.MustCompile(`(?m)^FROM (\S+@sha256:[0-9a-f]{64}) AS (\w+)$`)

// images maps each tool to its image, pinned by checksum.
var images = func() map[string]string {
	pinned := map[string]string{}
	for _, match := range fromLine.FindAllStringSubmatch(dockerfile, -1) {
		pinned[match[2]] = match[1]
	}
	return pinned
}()

// Scanner runs the tools that the configuration turns on.
type Scanner struct {
	Tools  execx.Runner
	Config config.Scanners

	cacheDir string
	failed   error // of the preparation
}

// Prepare downloads the list of vulnerabilities for Trivy into dir. This is the
// only step with network. When it fails, every scan says so.
func (s *Scanner) Prepare(ctx context.Context, dir string) {
	if s == nil || !s.Config.Trivy {
		return
	}
	s.cacheDir = dir
	if s.failed = os.MkdirAll(dir, 0o750); s.failed != nil {
		return
	}
	_, s.failed = s.run(ctx, Trivy, []string{"--volume", dir + ":" + cache}, "image", "--cache-dir", cache, "--download-db-only", "--skip-version-check", "--disable-telemetry")
}

// Vulnerabilities asks Trivy about the lockfiles in dir. It returns nil when
// Trivy is off.
func (s *Scanner) Vulnerabilities(ctx context.Context, dir string, exclude []string) (*source.Trivy, error) {
	if s == nil || !s.Config.Trivy {
		return nil, nil
	}
	if s.failed != nil {
		return nil, s.failed
	}
	report, err := s.offline(ctx, Trivy, dir, []string{"--volume", s.cacheDir + ":" + cache + ":ro"},
		"fs", "--cache-dir", cache, "--cache-backend", "memory", "--skip-db-update", "--skip-java-db-update", "--offline-scan",
		"--skip-version-check", "--disable-telemetry", "--scanners", "vuln", "--quiet", "--format", "json", checkout)
	if err != nil {
		return nil, err
	}
	found, err := source.NewTrivy(report)
	if err != nil {
		return nil, err
	}
	return found.Without(func(path string) bool { return excluded(exclude, path) }), nil
}

// Weaknesses looks for leaked secrets and unsafe workflows in dir.
func (s *Scanner) Weaknesses(ctx context.Context, dir string) Weaknesses {
	var result Weaknesses
	if s == nil {
		return result
	}
	for _, tool := range []struct {
		name string
		on   bool
		look func(context.Context, string) ([]model.Weakness, error)
	}{{Gitleaks, s.Config.Gitleaks, s.secrets}, {Zizmor, s.Config.Zizmor, s.workflows}} {
		if !tool.on {
			continue
		}
		found, err := tool.look(ctx, dir)
		if err != nil {
			result.Problems = append(result.Problems, err.Error())
			continue
		}
		result.Checked = append(result.Checked, tool.name)
		result.Found = append(result.Found, found...)
	}
	slices.SortStableFunc(result.Found, model.CompareWeaknesses)
	return result
}

// offline runs a tool on the checkout, without network.
func (s *Scanner) offline(ctx context.Context, tool, dir string, options []string, args ...string) ([]byte, error) {
	absolute, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	return s.run(ctx, tool, append(options, "--network", "none", "--volume", absolute+":"+checkout+":ro"), args...)
}

// run starts a container and returns what the tool writes to its standard
// output. An error quotes the end of the tool's messages, never its report.
func (s *Scanner) run(ctx context.Context, tool string, options []string, args ...string) ([]byte, error) {
	if !s.Tools.Available("docker") {
		return nil, fmt.Errorf("%s could not run: docker is not installed", tool)
	}
	name := "mendwire-" + tool + "-" + strings.ToLower(rand.Text())
	command := []string{
		"run", "--rm", "--name", name, "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--tmpfs", "/tmp",
		"--user", strconv.Itoa(os.Getuid()) + ":" + strconv.Itoa(os.Getgid()),
	}
	report := &limited{}
	messages, err := s.Tools.Run(ctx, execx.Command{
		Name: "docker", Args: slices.Concat(command, options, []string{images[tool]}, args), Stdout: report, Timeout: timeout,
	})
	if err == nil && report.full {
		err = fmt.Errorf("its report is larger than %d MB", maxReport>>20)
	}
	if err != nil {
		// Stopping the docker command does not stop the container.
		_, _ = s.Tools.Run(context.WithoutCancel(ctx), execx.Command{Name: "docker", Args: []string{"rm", "--force", name}, Timeout: time.Minute})
		if tool == Gitleaks { // what it says could quote a secret
			messages = "run it by hand to see why"
		}
		return nil, &failure{tool, err, lastLine(messages)}
	}
	return report.buffer.Bytes(), nil
}

// failure is a tool that could not finish.
type failure struct {
	tool    string
	err     error
	message string
}

func (f *failure) Error() string {
	text := f.tool + " could not run: " + f.err.Error()
	if f.message != "" {
		text += ": " + f.message
	}
	return text
}

func (f *failure) Unwrap() error { return f.err }

func says(err error, text string) bool {
	var failed *failure
	return errors.As(err, &failed) && strings.Contains(failed.message, text)
}

func lastLine(text string) string {
	lines := strings.Split(strings.TrimSpace(text), "\n")
	line := []rune(strings.TrimSpace(lines[len(lines)-1]))
	return redact.Text(string(line[:min(len(line), 300)]))
}

// limited keeps a report in memory, up to a limit. The buffer is not embedded,
// because the copying would then go through its ReadFrom, which has no limit.
type limited struct {
	buffer bytes.Buffer
	full   bool
}

func (l *limited) Write(data []byte) (int, error) {
	if l.buffer.Len()+len(data) > maxReport {
		l.full = true
		return len(data), nil
	}
	return l.buffer.Write(data)
}

// excluded reports whether a path or a folder above it matches a pattern.
func excluded(patterns []string, path string) bool {
	for ; path != "." && path != "/" && path != ""; path = filepath.ToSlash(filepath.Dir(path)) {
		if glob.MatchAny(patterns, path) {
			return true
		}
	}
	return false
}
