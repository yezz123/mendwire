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

func TestBefore(t *testing.T) {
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
		git("commit", "--quiet", "--message", "change")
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

	merged := at("trunk", "3")
	merge := head(merged)
	inside := Open(execx.System{}, filepath.Join(merged.Dir, "web"))
	tree := filepath.Join(t.TempDir(), "before")
	for older, want := range map[string]string{"HEAD^1": "one\n", "HEAD^2^1": "two\n"} {
		dir, err := inside.Before(ctx, merge, older, tree)
		if err != nil || dir != filepath.Join(tree, "web") {
			t.Fatalf("%s: folder = %q, %v", older, dir, err)
		}
		if text, err := os.ReadFile(filepath.Join(dir, "a.txt")); err != nil || string(text) != want {
			t.Errorf("%s: a.txt = %q, %v", older, text, err)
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
	}

	change := head(at("change", "1"))
	for name, tt := range map[string]struct {
		repo        *Repo
		head, older string
		want        error
	}{
		"another commit":            {merged, change, "HEAD^1", ErrOtherCommit},
		"the parent is not fetched": {at("trunk", "1"), merge, "HEAD^1", ErrShallow},
		"the commit is not fetched": {at("trunk", "1"), merge, change, ErrShallow},
	} {
		if _, err := tt.repo.Before(ctx, tt.head, tt.older, filepath.Join(t.TempDir(), "before")); !errors.Is(err, tt.want) {
			t.Errorf("%s: %v, want %v", name, err, tt.want)
		}
	}
	if _, err := Open(execx.System{}, t.TempDir()).Before(ctx, merge, "HEAD^1", tree); err == nil || !strings.Contains(err.Error(), "not a git repository") {
		t.Errorf("no repository: %v", err)
	}
}
