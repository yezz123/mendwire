// Package gittest makes Git repositories for tests. They are the same on every
// computer, because nothing reads the Git settings of its owner.
package gittest

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/execx"
)

// Repository returns a new repository with one commit on the branch main.
func Repository(t testing.TB, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, text := range files {
		Write(t, dir, name, text)
	}
	Init(t, dir)
	return dir
}

// Init makes a folder a repository, and commits what is in it.
func Init(t testing.TB, dir string) {
	t.Helper()
	Git(t, dir, "init", "--quiet", "--initial-branch", "main")
	Commit(t, dir)
}

// Commit commits everything in a folder, and returns the commit.
func Commit(t testing.TB, dir string) string {
	t.Helper()
	Git(t, dir, "add", "--all")
	Git(t, dir, "commit", "--quiet", "--allow-empty", "--message", "change")
	return Git(t, dir, "rev-parse", "HEAD")
}

// Write saves a file, and makes the folders above it.
func Write(t testing.TB, dir, name, text string) {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// Git runs a command in a folder, and returns what it prints.
func Git(t testing.TB, dir string, args ...string) string {
	t.Helper()
	var output, messages strings.Builder
	// After a commit, git would tidy up in the background. A test that clones the
	// repository then can fail, because a file vanishes while git copies it.
	command := exec.Command("git", append([]string{"-c", "maintenance.auto=false", "-c", "core.excludesFile=" + os.DevNull}, args...)...)
	command.Dir, command.Stdout, command.Stderr = dir, &output, &messages
	// When a Git hook runs the tests, GIT_DIR and others name the hook's repository.
	command.Env = append(execx.SafeEnviron(os.Environ()), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.test", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.test")
	if err := command.Run(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, messages.String())
	}
	return strings.TrimSpace(output.String())
}
