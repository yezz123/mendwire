package agent

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/execx"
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
	work := task()
	work.Dir, work.Closed = dir, []string{"settings.py", "removed-by-the-update.py"}
	runner := &curious{path: path}
	if _, err := (&Agent{host(runner, "key")}).Run(context.Background(), work); err != nil {
		t.Fatal(err)
	}
	if runner.saw != notice {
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
		work := task()
		work.Dir, work.Closed = dir, []string{"a.py", name}
		if _, err := (&Agent{host(runner, "key")}).Run(context.Background(), work); err == nil || !strings.Contains(err.Error(), "could not be closed") || runner.saw != "" {
			t.Errorf("%s: saw %q, %v", name, runner.saw, err)
		}
		if data, err := os.ReadFile(first); err != nil || string(data) != password {
			t.Errorf("%s: the other file is %q, %v", name, data, err)
		}
	}
}
