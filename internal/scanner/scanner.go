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
	"io"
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
	// GitleaksHistory is Gitleaks again, on the older commits. It has a name of its
	// own because it can fail alone, and because its results need another answer.
	GitleaksHistory = "gitleaks-history"
	Opengrep        = "opengrep"
	// Access is no program. Agents look for places that somebody can use who should
	// not, and what they prove gets an issue like the results of the tools.
	Access = "access"
)

// OwnFiles lists the checks that find problems in a project's own files. Each of
// them has its own issue. Trivy also knows about vulnerable packages, and that
// goes to the other findings.
var OwnFiles = []string{Gitleaks, GitleaksHistory, Opengrep, Access, Zizmor, Trivy}

// CheckOf returns the name in OwnFiles of the check that found a weakness.
func CheckOf(found model.Weakness) string {
	if found.Tool == Gitleaks && found.Commit != "" {
		return GitleaksHistory
	}
	return found.Tool
}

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

// dockerError is what Docker itself says when it cannot start a container. The
// tool has said nothing then, and the line after it only recommends the help.
var dockerError = regexp.MustCompile(`(?m)^(?:docker: Error response from daemon: |(?:docker: )?(?:Cannot connect to the Docker daemon|failed to connect to the docker API) ).+$`)

// Image returns the image of a tool. Another image can find other things.
func Image(tool string) string { return images[tool] }

// Scanner runs the tools that the configuration turns on.
type Scanner struct {
	Runner execx.Runner
	Config config.Scanners

	cacheDir string
	failed   error // of the preparation

	// For Opengrep: the folder with the rules, the image, and what went wrong.
	ruleDir, opengrep string
	noCode            error
}

// Prepare downloads the list of vulnerabilities for Trivy into dir, and
// Opengrep. This is the only step with network. When it fails, every scan says
// so.
func (s *Scanner) Prepare(ctx context.Context, dir string) {
	if s == nil {
		return
	}
	if s.Config.Opengrep {
		s.noCode = s.prepareCode(ctx, dir)
	}
	if !s.Config.Trivy {
		return
	}
	s.cacheDir = dir
	if s.failed = os.MkdirAll(dir, 0o750); s.failed != nil {
		return
	}
	_, s.failed = s.run(ctx, Trivy, nil, []string{"--volume", dir + ":" + cache}, "image", "--cache-dir", cache, "--download-db-only", "--skip-version-check", "--disable-telemetry")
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
	report, err := s.offline(ctx, Trivy, dir, nil, []string{"--volume", s.cacheDir + ":" + cache + ":ro"},
		"fs", "--cache-dir", cache, "--cache-backend", "memory", "--skip-db-update", "--skip-java-db-update", "--offline-scan",
		"--skip-version-check", "--disable-telemetry", "--scanners", "vuln", "--quiet", "--format", "json", checkout)
	if err != nil {
		return nil, err
	}
	found, err := source.NewTrivy(report)
	if err != nil {
		return nil, err
	}
	return found.Without(func(path string) bool { return glob.MatchAny(exclude, path) }), nil
}

// Weaknesses looks for problems in the project's own files in dir. A tool may
// leave out the excluded files without saying so. What it found in them stays in
// the result, until Exclude drops it.
func (s *Scanner) Weaknesses(ctx context.Context, dir string, exclude []string) Weaknesses {
	var result Weaknesses
	if s == nil {
		return result
	}
	code := func(ctx context.Context, dir string, exclude []string) ([]model.Weakness, error) {
		found, notices, err := s.code(ctx, dir, exclude)
		result.Notices = append(result.Notices, notices...)
		return found, err
	}
	for _, tool := range []struct {
		name string
		on   bool
		look func(context.Context, string, []string) ([]model.Weakness, error)
	}{{Gitleaks, s.Config.Gitleaks, s.secrets}, {Opengrep, s.Config.Opengrep, code}, {Zizmor, s.Config.Zizmor, s.workflows}, {Trivy, s.Config.TrivyConfig, s.settings}} {
		if !tool.on {
			continue
		}
		found, err := tool.look(ctx, dir, exclude)
		result.Found = append(result.Found, found...)
		if err != nil {
			result.Problems = append(result.Problems, err.Error())
			continue
		}
		result.Checked = append(result.Checked, tool.name)
	}
	slices.SortStableFunc(result.Found, model.CompareWeaknesses)
	return result
}

// offline runs a tool on the checkout, without network. Its messages can go to a
// writer too.
func (s *Scanner) offline(ctx context.Context, tool, dir string, messages io.Writer, options []string, args ...string) ([]byte, error) {
	absolute, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	// Unlike --volume, this fails when Docker cannot see the folder, as in a job
	// that runs in a container itself. With an empty folder, all would look fine.
	source := strings.ReplaceAll("source="+absolute, `"`, `""`)
	return s.run(ctx, tool, messages, append(options, "--network", "none", "--mount", `type=bind,"`+source+`",target=`+checkout+",readonly"), args...)
}

// run starts a container and returns what the tool writes to its standard
// output. An error quotes the end of the tool's messages, never its report.
func (s *Scanner) run(ctx context.Context, tool string, log io.Writer, options []string, args ...string) ([]byte, error) {
	if !s.Runner.Available("docker") {
		return nil, fmt.Errorf("%s could not run: docker is not installed", tool)
	}
	name := "mendwire-" + tool + "-" + strings.ToLower(rand.Text())
	// Without --quiet, Docker writes about the download of an image between the
	// messages of the tool, and the first look would seem incomplete.
	command := []string{"run", "--rm", "--quiet", "--name", name, "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--tmpfs", "/tmp"}
	if user := os.Getuid(); user >= 0 { // Windows has none
		command = append(command, "--user", strconv.Itoa(user)+":"+strconv.Itoa(os.Getgid()))
	}
	image, limit := images[tool], timeout
	if tool == Opengrep {
		image, limit = s.opengrep, codeTimeout
	}
	report := &limited{}
	messages, err := s.Runner.Run(ctx, execx.Command{
		Name: "docker", Args: slices.Concat(command, options, []string{image}, args), Stdout: report, Stderr: log, Timeout: limit,
	})
	if err == nil && report.full {
		err = fmt.Errorf("its report is larger than %d MB", maxReport>>20)
	}
	if err != nil {
		// Stopping the docker command does not stop the container.
		_, _ = s.Runner.Run(context.WithoutCancel(ctx), execx.Command{Name: "docker", Args: []string{"rm", "--force", name}, Timeout: time.Minute})
		if refused := dockerError.FindString(messages); refused != "" {
			messages = refused
		} else if tool == Gitleaks || tool == Opengrep { // what they say could quote a secret, or other code
			messages = "run it by hand to see why"
		}
		return nil, &failure{tool, err, redact.LastLine(messages)}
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
	failed, ok := errors.AsType[*failure](err)
	return ok && strings.Contains(failed.message, text)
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
