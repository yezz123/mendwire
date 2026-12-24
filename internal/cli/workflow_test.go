package cli

import (
	"bytes"
	"io"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestWorkflowOutputs(t *testing.T) {
	t.Parallel()
	file := filepath.Join(t.TempDir(), "output")
	w := workflow{outputFile: file}
	for _, outputs := range [][]output{{{"a", "1"}, {"b", "x=y"}}, {{"c", ""}}} {
		if err := w.setOutputs(outputs); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.setOutputs([]output{{"d", "4"}, {"e", "5\nresult=passed"}}); err == nil {
		t.Error("a line break in a value was accepted")
	}
	if got := read(t, file); got != "a=1\nb=x=y\nc=\n" {
		t.Errorf("outputs = %q", got)
	}
	if err := (workflow{}).setOutputs([]output{{"a", "1"}}); err != nil {
		t.Errorf("outside of GitHub Actions: %v", err)
	}
}

func TestWorkflowSummaryHasALimit(t *testing.T) {
	t.Parallel()
	short := "# Report\n"
	if got := shorten(short); got != short {
		t.Errorf("short summary = %q", got)
	}
	got := shorten(strings.Repeat("a line with é\n", maxSummary/10))
	if len(got) > maxSummary+100 || !strings.Contains(got, "\na line with é\n\nThe rest is left out") {
		t.Errorf("long summary has %d bytes and ends with %q", len(got), got[len(got)-120:])
	}
}

func TestWorkflowDoesNotObeyOutsideText(t *testing.T) {
	t.Parallel()
	var log bytes.Buffer
	w := workflow{log: &log}
	err := w.quote(func(out io.Writer) error {
		_, err := io.WriteString(out, "::warning::from a package\n")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	w.annotate("error", "50% of\n::warning::them")
	want := regexp.MustCompile(`^::stop-commands::(\w{20,})\n::warning::from a package\n::(\w{20,})::\n::error title=Mendwire::50%25 of%0A::warning::them\n$`)
	if got := want.FindStringSubmatch(log.String()); got == nil || got[1] != got[2] {
		t.Errorf("log = %q", log.String())
	}
}
