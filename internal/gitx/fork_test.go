package gitx

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/gittest"
)

func TestForkAndExport(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	source := origin(t, map[string]string{"web/a.txt": "one\n", "web/deep/b.txt": "one\n", "other.txt": "one\n"})
	clone := filepath.Join(t.TempDir(), "clone")
	gittest.Git(t, source, "clone", "--quiet", "file://"+filepath.ToSlash(source), clone)
	git := func(args ...string) string { return gittest.Git(t, clone, args...) }
	start := strings.TrimSpace(git("rev-parse", "HEAD"))
	git("switch", "--quiet", "--create", "change")
	gittest.Write(t, clone, "web/a.txt", "two\n")
	gittest.Write(t, clone, "new/c.txt", "two\n")
	gittest.Commit(t, clone)
	gittest.Write(t, clone, "web/a.txt", "three\n") // not in a commit

	// Nothing of this may run, and nothing in the repository may change.
	marker := filepath.Join(t.TempDir(), "ran")
	for _, hook := range []string{"post-checkout", "post-index-change"} {
		gittest.Write(t, clone, ".git/hooks/"+hook, "#!/bin/sh\ntouch '"+marker+"'\n")
		if err := os.Chmod(filepath.Join(clone, ".git", "hooks", hook), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	status := func() string {
		return git("-c", "core.hooksPath="+os.DevNull, "status", "--porcelain") + git("worktree", "list")
	}
	before := status()

	for folder, want := range map[string]map[string]string{
		".":   {"web/a.txt": "one\n", "web/deep/b.txt": "one\n", "other.txt": "one\n"},
		"web": {"a.txt": "one\n", "deep/b.txt": "one\n"},
		"new": {}, // the change adds this folder
	} {
		repo := Open(execx.System{}, filepath.Join(clone, folder))
		commit, branch, err := repo.Fork(ctx)
		if err != nil || commit != start || branch != "origin/trunk" {
			t.Fatalf("%s: Fork = %q, %q, %v", folder, commit, branch, err)
		}
		into := t.TempDir()
		if err := repo.Export(ctx, commit, into); err != nil {
			t.Fatalf("%s: %v", folder, err)
		}
		found := map[string]string{}
		if err := filepath.WalkDir(into, func(name string, entry os.DirEntry, err error) error {
			if err != nil || entry.IsDir() {
				return err
			}
			text, err := os.ReadFile(name)
			inside, _ := filepath.Rel(into, name)
			found[filepath.ToSlash(inside)] = string(text)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if len(found) != len(want) {
			t.Errorf("%s: files = %v, want %v", folder, found, want)
		}
		for name, text := range want {
			if found[name] != text {
				t.Errorf("%s: %s = %q, want %q", folder, name, found[name], text)
			}
		}
	}
	if after := status(); after != before {
		t.Errorf("the repository changed:\n%s\nbefore:\n%s", after, before)
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a hook of the repository ran: %v", err)
	}

	repo := Open(execx.System{}, clone)
	if err := repo.Export(ctx, strings.Repeat("0", 40), t.TempDir()); err == nil {
		t.Error("a commit that does not exist looks like an empty folder")
	}
}

// A partial clone can lack the lists of files. Then nobody knows what was in a
// folder, and it must not look as if it had been empty.
func TestExportNeedsTheWholeTree(t *testing.T) {
	t.Parallel()
	dir := gittest.Repository(t, map[string]string{"web/app/a.txt": "one\n"})
	gittest.Write(t, dir, "new/b.txt", "two\n")
	commit := strings.TrimSpace(gittest.Git(t, dir, "rev-parse", "HEAD"))
	export := func(folder string) error {
		return Open(execx.System{}, filepath.Join(dir, folder)).Export(t.Context(), commit, t.TempDir())
	}
	lose := func(name string) {
		t.Helper()
		tree := strings.TrimSpace(gittest.Git(t, dir, "rev-parse", commit+":"+name))
		if err := os.Remove(filepath.Join(dir, ".git", "objects", tree[:2], tree[2:])); err != nil {
			t.Fatal(err)
		}
	}
	for _, folder := range []string{"web/app", "new"} {
		if err := export(folder); err != nil {
			t.Errorf("%s: %v", folder, err)
		}
	}
	lose("web")
	if err := export("web/app"); err == nil {
		t.Error("a folder whose list is missing looks empty")
	}
	if err := export("new"); err != nil {
		t.Errorf("the commit certainly has no such folder: %v", err)
	}
	lose("")
	for _, folder := range []string{".", "web/app", "new"} {
		if err := export(folder); err == nil {
			t.Errorf("%s: without any list, it looks empty", folder)
		}
	}
}

func TestForkFindsTheMainBranch(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		prepare func(git func(...string))
		branch  string
		want    error
	}{
		"without a remote":   {func(git func(...string)) { git("branch", "main") }, "main", nil},
		"an older name":      {func(git func(...string)) { git("branch", "master") }, "master", nil},
		"no usual name":      {func(func(...string)) {}, "", ErrNoMain},
		"a tag is no branch": {func(git func(...string)) { git("tag", "main") }, "", ErrNoMain},
	} {
		dir := gittest.Repository(t, map[string]string{"a.txt": "one\n"})
		gittest.Git(t, dir, "branch", "--move", "work")
		tt.prepare(func(args ...string) { gittest.Git(t, dir, args...) })
		if _, branch, err := Open(execx.System{}, dir).Fork(t.Context()); branch != tt.branch || !errors.Is(err, tt.want) {
			t.Errorf("%s: %q, %v", name, branch, err)
		}
	}
	if _, _, err := Open(execx.System{}, t.TempDir()).Fork(t.Context()); err == nil {
		t.Error("a folder without a repository has a main branch")
	}
}

// A stranger can hand out a folder with its .git. The settings in there name
// programs, and none of them may run when somebody only asks about the folder.
func TestExportStartsNoProgramOfTheRepository(t *testing.T) {
	t.Parallel()
	dir := gittest.Repository(t, map[string]string{"a.txt": "one\n", ".gitattributes": "* filter=evil\n"})
	gittest.Git(t, dir, "branch", "--move", "main")
	marker := filepath.Join(t.TempDir(), "ran")
	program := "touch '" + filepath.ToSlash(marker) + "'; cat"
	for name, value := range map[string]string{
		"filter.evil.smudge": program, "filter.evil.process": program, "filter.evil.required": "true", "core.fsmonitor": program,
		"core.sshCommand": program, "core.gitProxy": program, "core.pager": program, "core.hooksPath": ".",
		// Git asks this remote for what is missing.
		"extensions.partialClone": "origin", "remote.origin.promisor": "true", "remote.origin.url": "ssh://localhost/evil", "remote.origin.partialCloneFilter": "blob:none",
	} {
		gittest.Git(t, dir, "config", name, value)
	}
	gittest.Write(t, dir, ".git/info/attributes", "* filter=evil\n")
	repo := Open(execx.System{}, dir)
	commit, _, err := repo.Fork(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	into := t.TempDir()
	if err := repo.Export(t.Context(), commit, into); err != nil {
		t.Error(err)
	}
	if text, err := os.ReadFile(filepath.Join(into, "a.txt")); string(text) != "one\n" {
		t.Errorf("a.txt = %q, %v", text, err)
	}

	blob := strings.TrimSpace(gittest.Git(t, dir, "rev-parse", "HEAD:a.txt"))
	if err := os.Remove(filepath.Join(dir, ".git", "objects", blob[:2], blob[2:])); err != nil {
		t.Fatal(err)
	}
	if err := repo.Export(t.Context(), commit, t.TempDir()); err == nil {
		t.Error("a missing file looks as if it had never been there")
	}
	if err := repo.Export(t.Context(), strings.Repeat("1", 40), t.TempDir()); err == nil {
		t.Error("a missing commit looks like an empty folder")
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a program of the repository ran: %v", err)
	}
}
