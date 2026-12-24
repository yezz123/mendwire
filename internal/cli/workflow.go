package cli

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// workflow talks to GitHub Actions, which reads special lines in what a step
// prints, and files that it made for the step.
type workflow struct {
	log         io.Writer
	outputFile  string
	summaryFile string
}

// output is one output of a step.
type output struct{ name, value string }

func (a *App) workflow() workflow {
	return workflow{log: a.Stdout, outputFile: a.Getenv("GITHUB_OUTPUT"), summaryFile: a.Getenv("GITHUB_STEP_SUMMARY")}
}

// setOutputs writes one output in each line. A line break in a value could add
// an output that nobody meant, so it is an error.
func (w workflow) setOutputs(outputs []output) error {
	var lines strings.Builder
	for _, output := range outputs {
		if strings.ContainsAny(output.value, "\r\n") {
			return fmt.Errorf("the output %s has a line break: %q", output.name, output.value)
		}
		fmt.Fprintf(&lines, "%s=%s\n", output.name, output.value)
	}
	return appendFile(w.outputFile, lines.String())
}

// addSummary shows Markdown on the page of the run.
func (w workflow) addSummary(markdown string) error {
	return appendFile(w.summaryFile, shorten(markdown))
}

// annotate shows a message on the page of the run, and in the pull request. The
// level is "error", "warning" or "notice".
func (w workflow) annotate(level, message string) {
	escaped := strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A").Replace(message)
	fmt.Fprintf(w.log, "::%s title=Mendwire::%s\n", level, escaped)
}

// quote prints text from outside. Until it is done, GitHub takes lines such as
// "::error::" for text. Nobody can guess the word that ends this.
func (w workflow) quote(write func(io.Writer) error) error {
	word := rand.Text()
	fmt.Fprintf(w.log, "::stop-commands::%s\n", word)
	defer fmt.Fprintf(w.log, "::%s::\n", word)
	return write(w.log)
}

// maxSummary is a little less than the 1 MiB that GitHub accepts from a step. It
// shows nothing of a longer summary.
const maxSummary = 1_000_000

func shorten(markdown string) string {
	if len(markdown) <= maxSummary {
		return markdown
	}
	end := strings.LastIndexByte(markdown[:maxSummary], '\n') + 1
	return markdown[:end] + "\nThe rest is left out, because GitHub does not show longer summaries.\n"
}

// appendFile adds text to a file. Without a path it does nothing, because GitHub
// Actions did not start this process then.
func appendFile(path, text string) error {
	if path == "" {
		return nil
	}
	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = file.WriteString(text)
	return errors.Join(err, file.Close())
}
