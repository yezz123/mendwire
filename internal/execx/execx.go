// Package execx runs external tools with a timeout, a bounded output buffer and
// an environment that never includes the caller's secrets.
package execx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"
)

const (
	defaultTimeout = 5 * time.Minute
	outputLimit    = 64 << 10
	stopGrace      = 5 * time.Second
)

// ErrTimeout is in the error of a command that Run stopped at its time limit.
var ErrTimeout = errors.New("timed out")

// Command describes a tool to run.
type Command struct {
	Dir  string
	Name string
	Args []string
	// Env adds variables on top of the safe environment.
	Env   []string
	Stdin string
	// Input takes the place of Stdin for a program that Mendwire talks to while it
	// runs. With an *os.File, the program reads from it directly.
	Input io.Reader
	// Stdout receives the standard output, whole and apart from the messages,
	// which Run still returns.
	Stdout io.Writer
	// Stderr also receives all messages, for a tool that says there what it left
	// out.
	Stderr  io.Writer
	Timeout time.Duration // defaults to five minutes
}

// String returns the command line for logs.
func (c Command) String() string { return strings.Join(append([]string{c.Name}, c.Args...), " ") }

// Runner runs commands. Tests replace it to avoid needing the real tools.
type Runner interface {
	// Run returns the output and the messages mixed, and only the end of a long
	// text. This is for people to read. To read data, set the command's Stdout.
	Run(ctx context.Context, command Command) (string, error)
	// Available reports whether the tool is installed.
	Available(name string) bool
}

// System runs commands on this machine.
type System struct{}

// Available implements Runner.
func (System) Available(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

// Run implements Runner.
func (System) Run(ctx context.Context, command Command) (string, error) {
	timeout := command.Timeout
	if timeout == 0 {
		timeout = defaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	output := &tail{limit: outputLimit}
	process := exec.CommandContext(ctx, command.Name, command.Args...)
	process.Dir = command.Dir
	process.Env = append(SafeEnviron(os.Environ()), command.Env...)
	process.Stdout, process.Stderr = output, output
	if command.Stdout != nil {
		process.Stdout = command.Stdout
	}
	if command.Stderr != nil {
		process.Stderr = io.MultiWriter(output, command.Stderr)
	}
	process.WaitDelay = stopGrace
	switch {
	case command.Input != nil:
		process.Stdin = command.Input
	case command.Stdin != "":
		process.Stdin = strings.NewReader(command.Stdin)
	}
	stopLeftovers := ownGroup(process)

	err := process.Run()
	stopLeftovers()
	if errors.Is(err, exec.ErrWaitDelay) {
		err = nil // the tool ended well, and only a leftover kept the output open
	}
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return output.String(), fmt.Errorf("%s: %w after %s", command.Name, ErrTimeout, timeout)
	case err != nil:
		return output.String(), fmt.Errorf("%s: %w", command.Name, err)
	}
	return output.String(), nil
}

// safeVariables lists what a build tool needs. Everything else is dropped,
// because package managers and test suites run third-party code that must not
// see tokens. This is an allow list so that new secrets are safe by default.
var safeVariables = map[string]bool{
	"PATH": true, "HOME": true, "USER": true, "SHELL": true, "TMPDIR": true, "TERM": true,
	"LANG": true, "LC_ALL": true, "TZ": true, "CI": true,
	"HTTP_PROXY": true, "HTTPS_PROXY": true, "NO_PROXY": true,
	"http_proxy": true, "https_proxy": true, "no_proxy": true,
	"SSL_CERT_FILE": true, "SSL_CERT_DIR": true, "NODE_EXTRA_CA_CERTS": true,
	"XDG_CACHE_HOME": true, "XDG_CONFIG_HOME": true, "XDG_DATA_HOME": true,
	"GOROOT": true, "GOPATH": true, "GOCACHE": true, "GOMODCACHE": true, "GOPROXY": true, "GOTOOLCHAIN": true,
	// Without these, go asks public servers about private modules.
	"GOPRIVATE": true, "GONOPROXY": true, "GONOSUMDB": true, "GOSUMDB": true,
	"UV_CACHE_DIR": true, "UV_PYTHON_INSTALL_DIR": true, "npm_config_cache": true, "PNPM_HOME": true,
	"CARGO_HOME": true, "RUSTUP_HOME": true, "JAVA_HOME": true,
}

// SafeEnviron filters an environment down to the variables tools need.
func SafeEnviron(environ []string) []string {
	var safe []string
	for _, entry := range environ {
		if name, _, _ := strings.Cut(entry, "="); safeVariables[name] {
			safe = append(safe, entry)
		}
	}
	return safe
}

// tail keeps the last limit bytes written to it.
type tail struct {
	data    []byte
	limit   int
	dropped bool
}

func (t *tail) Write(p []byte) (int, error) {
	t.data = append(t.data, p...)
	if extra := len(t.data) - t.limit; extra > 0 {
		t.data = append(t.data[:0], t.data[extra:]...)
		t.dropped = true
	}
	return len(p), nil
}

func (t *tail) String() string {
	text := strings.ToValidUTF8(string(t.data), "")
	if t.dropped {
		return "[earlier output omitted]\n" + text
	}
	return text
}
