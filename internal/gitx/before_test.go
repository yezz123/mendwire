package gitx

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/execx"
)

func TestBeforeMerge(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	source := origin(t, map[string]string{"web/a.txt": "one\n"})
	git := func(args ...string) {
		t.Helper()
		command := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false"}, args...)...)
		command.Dir = source
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, output)
		}
	}
	write := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(source, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		git("add", "--all")
		// Lines of a message that look like those of a merge.
		git("commit", "--quiet", "--message", "change\n\nparent 1\nparent 2")
	}
	git("switch", "--quiet", "--create", "change")
	write("web/a.txt", "two\n")
	write("web/a.txt", "three\n")
	git("switch", "--quiet", "trunk")
	write("b.txt", "other\n")
	git("merge", "--quiet", "--no-ff", "--message", "merge", "change")
	at := func(branch, depth string) *Repo {
		t.Helper()
		dir := filepath.Join(t.TempDir(), "clone")
		git("clone", "--quiet", "--depth", depth, "--branch", branch, "file://"+filepath.ToSlash(source), dir)
		return Open(execx.System{}, dir)
	}

	head := func(repo *Repo) string {
		t.Helper()
		commit, err := repo.Head(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return commit
	}

	merged := at("trunk", "2")
	merge := head(merged)
	inside := Open(execx.System{}, filepath.Join(merged.Dir, "web"))
	tree := filepath.Join(t.TempDir(), "before")
	dir, err := inside.BeforeMerge(ctx, merge, tree)
	if err != nil || dir != filepath.Join(tree, "web") {
		t.Fatalf("folder = %q, %v", dir, err)
	}
	if text, err := os.ReadFile(filepath.Join(dir, "a.txt")); err != nil || string(text) != "one\n" {
		t.Errorf("a.txt = %q, %v", text, err)
	}
	if text, err := os.ReadFile(filepath.Join(inside.Dir, "a.txt")); err != nil || string(text) != "three\n" {
		t.Errorf("the checkout changed: a.txt = %q, %v", text, err)
	}
	if err := inside.RemoveTree(ctx, tree); err != nil {
		t.Error(err)
	}
	if _, err := os.Stat(tree); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the second tree is still there: %v", err)
	}

	change := at("change", "3")
	for name, tt := range map[string]struct {
		repo  *Repo
		merge string
		want  error
	}{
		"one parent":          {change, head(change), ErrNoMerge},
		"another commit":      {merged, head(change), ErrNoMerge},
		"parents not fetched": {at("trunk", "1"), merge, ErrShallow},
	} {
		if _, err := tt.repo.BeforeMerge(ctx, tt.merge, filepath.Join(t.TempDir(), "before")); !errors.Is(err, tt.want) {
			t.Errorf("%s: %v, want %v", name, err, tt.want)
		}
	}
	if _, err := Open(execx.System{}, t.TempDir()).BeforeMerge(ctx, merge, tree); err == nil || !strings.Contains(err.Error(), "not a git repository") {
		t.Errorf("no repository: %v", err)
	}
}
