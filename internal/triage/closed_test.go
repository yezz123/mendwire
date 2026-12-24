package triage

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/model"
)

func TestClosedFilesStillCountAsProof(t *testing.T) {
	t.Parallel()
	dir := checkout(t)
	path := filepath.Join(dir, "app", "policy.py")
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o750); err != nil {
		t.Fatal(err)
	}
	project, err := Open(dir, []string{"app/policy.py", "./app/policy.py", "removed-by-the-update.py"})
	if err != nil {
		t.Fatal(err)
	}
	if seen, err := os.ReadFile(path); err != nil || string(seen) != notice {
		t.Errorf("a model sees %q, %v", seen, err)
	}
	if _, err := project.line(Proof{File: "app/policy.py", Line: 3, Text: "def path(request):"}); err != nil {
		t.Errorf("a line in it: %v", err)
	}
	if err := project.absent("def path(request)"); err == nil || !strings.Contains(err.Error(), "in app/policy.py") {
		t.Errorf("a search for a text in it: %v", err)
	}
	if err := os.Chmod(path, 0o600); err != nil { // a model can do this with a command
		t.Fatal(err)
	}
	if err := project.Close(); err != nil {
		t.Fatal(err)
	}
	if after, err := os.ReadFile(path); err != nil || string(after) != string(content) {
		t.Errorf("afterwards it holds %q, %v", after, err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o750 {
		t.Errorf("afterwards it is %v, %v", info.Mode(), err)
	}
}

func TestRunSaysWhenAFileStaysClosed(t *testing.T) {
	t.Parallel()
	dir, now := checkout(t), time.Now()
	asker := &fakeAsker{answer: func(question Question, id string) Answer {
		path := filepath.Join(dir, "app", "other.py")
		if err := os.Remove(path); err != nil {
			t.Error(err)
		}
		if err := os.Mkdir(path, 0o750); err != nil {
			t.Error(err)
		}
		return good(question, id)
	}}
	result, err := triager(asker, nil, &now).Run(context.Background(), Request{Dir: dir, Closed: []string{"app/other.py"}, Findings: []model.Finding{finding("starlette", "CVE-1")}})
	if err == nil || !strings.Contains(err.Error(), "app/other.py could not be put back") || len(result.Answers) != 1 {
		t.Errorf("%+v, %v", result, err)
	}
}

// Behind its notice, a closed file is as large as before.
func TestALargeClosedFileIsNotSearched(t *testing.T) {
	t.Parallel()
	dir := checkout(t)
	if err := os.WriteFile(filepath.Join(dir, "dump.sql"), []byte("StaticFiles"+strings.Repeat(" ", MaxFile)), 0o600); err != nil {
		t.Fatal(err)
	}
	project, err := Open(dir, []string{"dump.sql"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = project.Close() })
	if err := project.absent("StaticFiles"); err != nil {
		t.Error(err)
	}
}
