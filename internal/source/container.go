package source

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/execx"
)

const (
	pullTimeout = 10 * time.Minute
	// projectMount is where a container sees the project, and reportMount the
	// folder for its report.
	projectMount = "/src"
	reportMount  = "/out"
)

// container runs one tool from an image. The container cannot write to its
// own filesystem and has no capabilities.
type container struct {
	// tool is the name of the tool for people, such as Trivy.
	tool   string
	runner execx.Runner
	// image must name its content by digest.
	image string
	// env is added to the environment of docker, such as DOCKER_HOST.
	env []string
	// log receives what Docker and the tool printed when a step fails. That
	// text is untrusted, so it never becomes part of an error.
	log *slog.Logger
	// private marks a tool that may print a secret from the project. What it
	// prints during a scan is not even logged.
	private bool
	// nothing is the exit code with which the tool says that the project has
	// nothing for it to read, or 0 when it has no such code.
	nothing int
}

// pull makes sure that Docker answers and that the image is here.
func (c container) pull(ctx context.Context) error {
	switch {
	case !config.PinnedImage(c.image):
		return fmt.Errorf("the image %q has no @sha256: digest", c.image)
	case !c.runner.Available("docker"):
		return fmt.Errorf("docker is not installed, and %s only runs in a container", c.tool)
	}
	docker := func(timeout time.Duration, args ...string) execx.Command {
		return execx.Command{Name: "docker", Args: args, Env: c.env, Timeout: timeout}
	}
	if err := c.run(ctx, docker(time.Minute, "version", "--format", "{{.Server.Version}}"), "Docker does not answer; is it running?"); err != nil {
		return err
	}
	if _, err := c.runner.Run(ctx, docker(time.Minute, "image", "inspect", "--format", "{{.Id}}", c.image)); err != nil {
		return c.run(ctx, docker(pullTimeout, "pull", "--quiet", c.image), "could not pull the image "+c.image)
	}
	return nil
}

// command returns the command that runs the tool in a container. The tool runs
// as the user who runs Mendwire: without capabilities, not even root in the
// container may write to a folder that somebody else owns, and the folder for
// the report belongs to that user.
func (c container) command(timeout time.Duration, options []string, tool ...string) execx.Command {
	args := []string{"run", "--rm", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--tmpfs", "/tmp"}
	if uid := os.Getuid(); uid >= 0 { // -1 on Windows, where Docker maps the owner itself
		args = append(args, "--user", strconv.Itoa(uid)+":"+strconv.Itoa(os.Getgid()))
	}
	args = append(args, options...)
	args = append(args, c.image)
	return execx.Command{Name: "docker", Args: append(args, tool...), Env: c.env, Timeout: timeout}
}

// run runs one step. Its error says which step failed and how, in words that
// are safe to show anywhere.
func (c container) run(ctx context.Context, command execx.Command, failed string) error {
	output, err := c.runner.Run(ctx, command)
	if err == nil {
		return nil
	}
	if c.log != nil {
		c.log.Warn(c.tool+": "+failed, "error", err, "output", output)
	}
	return fmt.Errorf("%s (%w)", failed, err)
}

// scan runs the tool on a project, without a network, and returns the report
// that the tool wrote. The tool reads the project and can change nothing in
// it. It writes into a new folder outside the project, so that it can write
// nowhere else and a file in the project cannot pass for the report.
func (c container) scan(ctx context.Context, dir, report string, timeout time.Duration, options []string, tool ...string) ([]byte, error) {
	project, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("find the project folder: %w", err)
	}
	out, err := os.MkdirTemp("", "mendwire-"+strings.ToLower(c.tool)+"-")
	if err != nil {
		return nil, fmt.Errorf("make a folder for the report: %w", err)
	}
	defer os.RemoveAll(out)

	options = slices.Concat([]string{"--network", "none"}, options, []string{"-v", project + ":" + projectMount + ":ro", "-v", out + ":" + reportMount})
	output, err := c.runner.Run(ctx, c.command(timeout, options, tool...))
	switch {
	case err != nil && c.nothing != 0 && execx.ExitCode(err) == c.nothing:
		return nil, nil
	case err != nil && c.log != nil && c.private:
		c.log.Warn(c.tool+": the scan failed", "error", err)
	case err != nil && c.log != nil:
		c.log.Warn(c.tool+": the scan failed", "error", err, "output", output)
	}
	if err != nil {
		return nil, fmt.Errorf("the scan failed (%w)", err)
	}
	return readReport(out, report)
}

// once prepares a tool before its first scan. A failure is kept, so that every
// scan of the run reports it, and none passes for a scan that found nothing.
type once struct {
	mu      sync.Mutex
	done    bool
	failure error
}

func (o *once) do(ctx context.Context, prepare func(context.Context) error) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.done {
		return o.failure
	}
	err := prepare(ctx)
	if ctx.Err() != nil {
		return ctx.Err() // stopped, so the next run may try again
	}
	o.done, o.failure = true, err
	return err
}

// readReport reads the report from the folder a tool wrote it to. The tool
// read a project that nobody here trusts, so a link is not followed out of the
// folder, and only a plain file of at most MaxReportSize bytes counts.
func readReport(dir, name string) ([]byte, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open the folder of the report: %w", err)
	}
	defer root.Close()
	info, err := root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("wrote no report")
	}
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("the report is not a plain file")
	}
	file, err := root.Open(name)
	if err != nil {
		return nil, fmt.Errorf("open the report: %w", err)
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, MaxReportSize+1))
	if err != nil {
		return nil, fmt.Errorf("read the report: %w", err)
	}
	if len(data) > MaxReportSize {
		return nil, fmt.Errorf("the report is larger than %d MB", MaxReportSize>>20)
	}
	return data, nil
}

// projectPath turns a path that a tool saw in its container into one relative
// to the project. It reports false for a path outside the project.
func projectPath(name string) (string, bool) {
	relative, inside := strings.CutPrefix(path.Clean(name), projectMount+"/")
	return relative, inside && relative != ""
}
