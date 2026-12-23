package execx

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestRunHidesSecrets(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "hunter2")
	t.Setenv("MENDWIRE_ANYTHING_ELSE", "hunter2")
	output, err := System{}.Run(t.Context(), Command{Name: "env", Env: []string{"EXTRA=yes"}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(output, "hunter2") {
		t.Errorf("secrets reached the child process:\n%s", output)
	}
	if !strings.Contains(output, "EXTRA=yes") || !strings.Contains(output, "PATH=") {
		t.Errorf("expected variables are missing:\n%s", output)
	}
}

func TestRunStopsTheWholeGroupOnTimeout(t *testing.T) {
	t.Parallel()
	start := time.Now()
	_, err := System{}.Run(t.Context(), Command{
		Name: "sh", Args: []string{"-c", "sleep 30 & wait"}, Timeout: 200 * time.Millisecond,
	})
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Errorf("error = %v, want a timeout", err)
	}
	if elapsed := time.Since(start); elapsed > 4*time.Second {
		t.Errorf("took %s, so a child kept running", elapsed)
	}
}

func TestRunReportsFailureWithOutput(t *testing.T) {
	t.Parallel()
	output, err := System{}.Run(t.Context(), Command{Name: "sh", Args: []string{"-c", "echo broken; exit 3"}})
	if err == nil || !strings.Contains(output, "broken") {
		t.Errorf("output = %q, error = %v", output, err)
	}
}

func TestExitCode(t *testing.T) {
	t.Parallel()
	_, ended := System{}.Run(t.Context(), Command{Name: "sh", Args: []string{"-c", "exit 3"}})
	_, missing := System{}.Run(t.Context(), Command{Name: "mendwire-no-such-tool"})
	_, late := System{}.Run(t.Context(), Command{Name: "sleep", Args: []string{"30"}, Timeout: 100 * time.Millisecond})
	if got := ExitCode(ended); got != 3 {
		t.Errorf("exit code = %d, want 3 (%v)", got, ended)
	}
	for _, err := range []error{nil, missing, late} {
		if got := ExitCode(err); got != -1 {
			t.Errorf("exit code = %d for %v, want -1", got, err)
		}
	}
}

func TestTailKeepsTheEnd(t *testing.T) {
	t.Parallel()
	buffer := &tail{limit: 8}
	for _, chunk := range []string{"first ", "middle ", "the end!"} {
		if _, err := buffer.Write([]byte(chunk)); err != nil {
			t.Fatal(err)
		}
	}
	if got := buffer.String(); !strings.HasSuffix(got, "the end!") || strings.Contains(got, "first") {
		t.Errorf("tail = %q", got)
	}
}

func TestSafeEnvironIsAnAllowList(t *testing.T) {
	t.Parallel()
	got := SafeEnviron([]string{"PATH=/bin", "AWS_SECRET_ACCESS_KEY=x", "NPM_TOKEN=x", "HOME=/root"})
	if want := []string{"PATH=/bin", "HOME=/root"}; !slices.Equal(got, want) {
		t.Errorf("SafeEnviron = %v, want %v", got, want)
	}
}
