package execx

import (
	"errors"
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
	if !errors.Is(err, ErrTimeout) || err.Error() != "sh: timed out after 200ms" {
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
	settings := []string{
		"PATH=/bin", "HOME=/root",
		"GOPROXY=https://proxy.test", "GOPRIVATE=git.test/*", "GONOPROXY=git.test/*", "GONOSUMDB=git.test/*", "GOSUMDB=off",
	}
	got := SafeEnviron(append([]string{"AWS_SECRET_ACCESS_KEY=x", "NPM_TOKEN=x"}, settings...))
	if !slices.Equal(got, settings) {
		t.Errorf("SafeEnviron = %v, want %v", got, settings)
	}
}
