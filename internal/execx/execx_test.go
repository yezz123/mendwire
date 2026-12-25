package execx

import (
	"bufio"
	"errors"
	"io"
	"os"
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

// A server that the tests start could change the checkout later on.
func TestRunStopsWhatACommandLeavesBehind(t *testing.T) {
	t.Parallel()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	_, err = System{}.Run(t.Context(), Command{Name: "sh", Args: []string{"-c", "sleep 30 2>/dev/null & exit 0"}, Stdout: writer})
	if err := errors.Join(err, writer.Close(), reader.SetReadDeadline(time.Now().Add(10*time.Second))); err != nil {
		t.Fatal(err)
	}
	// The pipe ends when the last program that could write to it is gone.
	if _, err := io.ReadAll(reader); err != nil {
		t.Errorf("a program still runs: %v", err)
	}
}

// Here the leftover keeps the output open, and Run waits a moment for it. Only
// the command itself decides whether it worked.
func TestALeftoverIsNoFailure(t *testing.T) {
	t.Parallel()
	for script, want := range map[string]string{"sleep 30 & echo passed": "", "sleep 30 & echo broken; exit 3": "exit status 3"} {
		t.Run(script, func(t *testing.T) {
			t.Parallel()
			output, err := System{}.Run(t.Context(), Command{Name: "sh", Args: []string{"-c", script}})
			if (err != nil) != (want != "") || err != nil && !strings.Contains(err.Error(), want) || output == "" {
				t.Errorf("output = %q, error = %v, want %q", output, err, want)
			}
		})
	}
}

func TestRunReportsFailureWithOutput(t *testing.T) {
	t.Parallel()
	output, err := System{}.Run(t.Context(), Command{Name: "sh", Args: []string{"-c", "echo broken; exit 3"}})
	if err == nil || !strings.Contains(output, "broken") {
		t.Errorf("output = %q, error = %v", output, err)
	}
}

// The program answers before its input ends, so the two really talk.
func TestRunTalksToAProgram(t *testing.T) {
	t.Parallel()
	input, questions, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	answers, output := io.Pipe()
	done := make(chan error, 1)
	go func() {
		_, err := System{}.Run(t.Context(), Command{Name: "sh", Args: []string{"-c", "while read -r line; do echo \"heard $line\"; done"}, Input: input, Stdout: output, Timeout: 10 * time.Second})
		done <- errors.Join(err, output.Close())
	}()
	heard := bufio.NewScanner(answers)
	for _, word := range []string{"one", "two"} {
		if _, err := questions.WriteString(word + "\n"); err != nil {
			t.Fatal(err)
		}
		if !heard.Scan() || heard.Text() != "heard "+word {
			t.Fatalf("answer = %q, %v", heard.Text(), heard.Err())
		}
	}
	if err := errors.Join(questions.Close(), <-done); err != nil {
		t.Error(err)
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
	got := SafeEnviron(append([]string{"AWS_SECRET_ACCESS_KEY=x", "NPM_TOKEN=x", "MENDWIRE_TRACES=x", "OTEL_EXPORTER_OTLP_ENDPOINT=x", "OTEL_EXPORTER_OTLP_HEADERS=x"}, settings...))
	if !slices.Equal(got, settings) {
		t.Errorf("SafeEnviron = %v, want %v", got, settings)
	}
}
