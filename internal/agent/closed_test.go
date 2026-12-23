package agent

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/triage"
)

const password = "correct-horse-battery-9"

// curious reads a file from the disk, as Claude Code does, and then breaks it.
type curious struct {
	path, saw string
}

func (*curious) Available(string) bool { return true }

func (c *curious) Run(_ context.Context, command execx.Command) (string, error) {
	data, err := os.ReadFile(c.path)
	if err != nil {
		return "", err
	}
	c.saw = string(data)
	_, _ = io.WriteString(command.Stdout, `{"subtype":"success","result":"done"}`)
	return "", os.WriteFile(c.path, []byte("changed"), 0o600)
}

func TestTheAgentNeverSeesAFileWithASecret(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "settings.py")
	content := "PASSWORD = '" + password + "'\n"
	if err := os.WriteFile(path, []byte(content), 0o640); err != nil {
		t.Fatal(err)
	}
	work := task(t)
	work.Dir, work.Closed = dir, []string{"settings.py", "removed-by-the-update.py"}
	runner := &curious{path: path}
	if _, err := (&Agent{host(runner, "key")}).Run(context.Background(), work); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(runner.saw, "Mendwire closed this file") || strings.Contains(runner.saw, password) {
		t.Errorf("the agent saw %q", runner.saw)
	}
	data, err := os.ReadFile(path)
	info, _ := os.Stat(path)
	if err != nil || string(data) != content || info.Mode().Perm() != 0o640 {
		t.Errorf("afterwards the file is %q, %v, %v", data, info.Mode(), err)
	}

	// Without the list the same agent does see it, so this test can fail.
	work.Closed = nil
	if _, err := (&Agent{host(runner, "key")}).Run(context.Background(), work); err != nil || !strings.Contains(runner.saw, password) {
		t.Errorf("saw %q, %v", runner.saw, err)
	}
}

func TestTheAgentDoesNotStartWhenAFileStaysOpen(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	first := filepath.Join(dir, "a.py")
	if err := os.WriteFile(first, []byte(password), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "folder"), 0o750); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"folder", "../outside"} {
		runner := &curious{path: first}
		work := task(t)
		work.Dir, work.Closed = dir, []string{"a.py", name}
		if _, err := (&Agent{host(runner, "key")}).Run(context.Background(), work); err == nil || !strings.Contains(err.Error(), "could not be closed") || runner.saw != "" {
			t.Errorf("%s: saw %q, %v", name, runner.saw, err)
		}
		if data, err := os.ReadFile(first); err != nil || string(data) != password {
			t.Errorf("%s: the other file is %q, %v", name, data, err)
		}
	}
}

// overlap makes two questions about one checkout overlap: the second one starts
// while the first one runs, and reads the file at path when the first one is
// over.
type overlap struct {
	Reader
	path                          string
	firstRuns, bothRun, firstOver chan struct{}
	saw                           string
}

func (o *overlap) Ask(ctx context.Context, dir string, question triage.Question, budgetUSD float64) (triage.Reply, error) {
	if question.Package == "second" {
		<-o.firstRuns
	}
	return o.Reader.Ask(ctx, dir, question, budgetUSD)
}

func (*overlap) Available(string) bool { return true }

func (o *overlap) Run(_ context.Context, command execx.Command) (string, error) {
	answer := `"vulnerability":"CVE-1","answer":"not sure","reason":"The code does not say enough."`
	if strings.Contains(command.Stdin, `"CVE-1"`) {
		close(o.firstRuns)
		<-o.bothRun
	} else {
		if o.saw == "" { // the second attempt finds nothing new
			close(o.bothRun)
		}
		<-o.firstOver
		data, err := os.ReadFile(o.path)
		if err != nil {
			return "", err
		}
		o.saw = string(data)
		answer = `"vulnerability":"CVE-2","answer":"not affected","reason":"No code of the project calls it.","proof":[{"search":"unsafe_load"}]`
	}
	_, err := io.WriteString(command.Stdout, `{"subtype":"success","structured_output":{"answers":[{`+answer+`}]}}`)
	return "", err
}

func (*overlap) Answer(string) (triage.Answer, bool) { return triage.Answer{}, false }

func (o *overlap) SaveAnswer(_ string, answer triage.Answer) {
	if answer.Vulnerability == "CVE-1" {
		close(o.firstOver)
	}
}

func TestAFileStaysClosedForAllQuestions(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) { // it fails at once when a question waits for ever
		dir := t.TempDir()
		asker := &overlap{path: filepath.Join(dir, "settings.py"), firstRuns: make(chan struct{}), bothRun: make(chan struct{}), firstOver: make(chan struct{})}
		asker.Host = host(asker, "key")
		content := "PASSWORD = '" + password + "'\nunsafe_load(request)\n"
		for path, text := range map[string]string{asker.path: content, filepath.Join(dir, "app.py"): "import settings\n"} {
			if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		finding := func(name, id string) model.Finding {
			return model.Finding{Component: model.Component{Ecosystem: "PyPI", Name: name}, Advisory: model.Advisory{ID: id, Summary: "unsafe_load() runs code"}}
		}
		triager := &triage.Triager{Asker: asker, Memory: asker, Budget: triage.NewBudget(5), Now: time.Now}
		result, err := triager.Run(t.Context(), triage.Request{
			Dir: dir, Closed: []string{"settings.py"}, Findings: []model.Finding{finding("first", "CVE-1"), finding("second", "CVE-2")},
		})
		if err != nil || len(result.Answers) != 2 || len(result.Problems) != 0 {
			t.Fatalf("%+v, %v", result, err)
		}
		if asker.saw == "" || strings.Contains(asker.saw, password) {
			t.Errorf("the second question saw %q", asker.saw)
		}
		if got := result.Answers[1]; got.Verdict != triage.NotSure { // the closed file does call it
			t.Errorf("the answer %q was taken: %s", got.Verdict, got.Reason)
		}
		if data, err := os.ReadFile(asker.path); err != nil || string(data) != content {
			t.Errorf("afterwards the file is %q, %v", data, err)
		}
	})
}
