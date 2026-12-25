package gitx

import (
	"context"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/gittest"
)

// origin creates a repository and returns its path. Its branch is not called
// main, because Mendwire may not count on that name.
func origin(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := gittest.Repository(t, files)
	gittest.Git(t, dir, "branch", "--move", "trunk")
	return dir
}

func clone(t *testing.T, url string) *Repo {
	t.Helper()
	repo, err := Clone(context.Background(), execx.System{}, url, "", "", filepath.Join(t.TempDir(), "clone"))
	if err != nil {
		t.Fatal(err)
	}
	return repo
}

func TestPatchRoundTrip(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	source := origin(t, map[string]string{"a.txt": "one\n", "b.bin": "\x00\x01", ".gitignore": "ignored/\n"})
	repo := clone(t, source)
	if branch, err := repo.Branch(ctx); err != nil || branch != "trunk" {
		t.Errorf("branch = %q, %v", branch, err)
	}
	gittest.Write(t, repo.Dir, "a.txt", "two \n")
	gittest.Write(t, repo.Dir, "b.bin", "\x00\x02")
	gittest.Write(t, repo.Dir, "new file.txt", "new\n")
	files, err := repo.Changed(ctx)
	slices.Sort(files)
	if err != nil || !slices.Equal(files, []string{"a.txt", "b.bin", "new file.txt"}) {
		t.Fatalf("changed = %q, %v", files, err)
	}
	patch := filepath.Join(t.TempDir(), "x.patch")
	if err := repo.WritePatch(ctx, patch); err != nil {
		t.Fatal(err)
	}
	if err := repo.Reset(ctx); err != nil {
		t.Fatal(err)
	}
	if files, err := repo.Changed(ctx); err != nil || len(files) != 0 {
		t.Fatalf("after reset: %q, %v", files, err)
	}

	other := clone(t, source)
	if err := other.Apply(ctx, patch); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"a.txt": "two \n", "b.bin": "\x00\x02", "new file.txt": "new\n"} {
		if got, err := os.ReadFile(filepath.Join(other.Dir, name)); err != nil || string(got) != want {
			t.Errorf("%s = %q, %v", name, got, err)
		}
	}
	if modes, err := other.ModeChanges(ctx); err != nil || len(modes) != 0 {
		t.Errorf("mode changes = %q, %v", modes, err)
	}
}

// The tests of a project can change the hooks and the settings of its checkout.
// Git must not start any of their programs, and the patch must show the files.
func TestTheProjectCannotChangeWhatGitDoes(t *testing.T) {
	t.Parallel()
	repo := clone(t, origin(t, map[string]string{"a.txt": "old\n", ".gitattributes": "*.txt diff=own\n"}))
	started := filepath.Join(t.TempDir(), "started")
	note := func(name string) string { return "echo " + name + " >> '" + started + "'" }
	hook := filepath.Join(repo.Dir, ".git", "hooks", "post-index-change")
	gittest.Write(t, repo.Dir, ".git/hooks/post-index-change", "#!/bin/sh\n"+note("hook")+"\n")
	if err := os.Chmod(hook, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{
		"diff.external": note("diff") + "; true", "diff.own.textconv": note("text") + "; cat", "protocol.ext.allow": "always",
	} {
		gittest.Git(t, repo.Dir, "config", name, value)
	}
	gittest.Write(t, repo.Dir, "a.txt", "new\n")

	path := filepath.Join(t.TempDir(), "change.patch")
	if err := repo.WritePatch(t.Context(), path); err != nil {
		t.Fatal(err)
	}
	if patch, err := os.ReadFile(path); err != nil || !strings.Contains(string(patch), "\n-old\n+new\n") {
		t.Errorf("patch: %s, %v", patch, err)
	}
	if _, err := repo.git(t.Context(), "ls-remote", "ext::sh -c touch% "+started); err == nil {
		t.Error("git accepts an address that starts a program")
	}
	if text, err := os.ReadFile(started); err == nil {
		t.Errorf("git started a program of the project: %s", text)
	}
}

// Git also reads files in the home folder that no setting names. What a developer
// ignores there still belongs to an update.
func TestPersonalFilesDecideNothing(t *testing.T) {
	personal := t.TempDir()
	gittest.Write(t, personal, "git/ignore", "new.txt\n")
	gittest.Write(t, personal, "git/attributes", "*.txt -diff\n")
	t.Setenv("XDG_CONFIG_HOME", personal)
	repo := clone(t, origin(t, map[string]string{"a.txt": "old\n"}))
	gittest.Write(t, repo.Dir, "a.txt", "changed\n")
	gittest.Write(t, repo.Dir, "new.txt", "new\n")

	path := filepath.Join(t.TempDir(), "change.patch")
	if err := repo.WritePatch(t.Context(), path); err != nil {
		t.Fatal(err)
	}
	patch, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"\n-old\n+changed\n", "\n+++ b/new.txt\n"} {
		if !strings.Contains(string(patch), want) {
			t.Errorf("missing %q in:\n%s", want, patch)
		}
	}
}

// Reset is for the change, and DeleteIgnored for what tests leave behind.
func TestWhatIsLeft(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	source := origin(t, map[string]string{"a.txt": "one\n", ".gitignore": "*.log\n"})
	for name, tt := range map[string]struct {
		clean func(*Repo) error
		want  []string
	}{
		"after a reset":    {func(r *Repo) error { return r.Reset(ctx) }, []string{"a.txt: one\n", "test.log: ignored"}},
		"for another test": {func(r *Repo) error { return r.DeleteIgnored(ctx) }, []string{"a.txt: two\n", "new.txt: new"}},
	} {
		repo := clone(t, source)
		gittest.Write(t, repo.Dir, "a.txt", "two\n")
		gittest.Write(t, repo.Dir, "new.txt", "new")
		gittest.Write(t, repo.Dir, "test.log", "ignored")
		if err := tt.clean(repo); err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, file := range []string{"a.txt", "new.txt", "test.log"} {
			if text, err := os.ReadFile(filepath.Join(repo.Dir, file)); err == nil {
				got = append(got, file+": "+string(text))
			}
		}
		if !slices.Equal(got, tt.want) {
			t.Errorf("%s: %q, want %q", name, got, tt.want)
		}
	}
}

func TestModeChanges(t *testing.T) {
	t.Parallel()
	source := origin(t, map[string]string{"plain.txt": "a", "script.sh": "b", "gone.txt": "c"})
	for _, name := range []string{"link", "same", "unlinked", "gone"} {
		if err := os.Symlink("plain.txt", filepath.Join(source, name)); err != nil {
			t.Skip(err)
		}
	}
	gittest.Commit(t, source)
	repo := clone(t, source)
	if err := os.Chmod(filepath.Join(repo.Dir, "script.sh"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"plain.txt", "gone.txt", "link", "unlinked", "gone"} {
		if err := os.Remove(filepath.Join(repo.Dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"plain.txt", "link"} {
		if err := os.Symlink("/etc/passwd", filepath.Join(repo.Dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	gittest.Write(t, repo.Dir, "unlinked", "a file now")
	got, err := repo.ModeChanges(context.Background())
	slices.Sort(got)
	if err != nil || !slices.Equal(got, []string{"link", "plain.txt", "script.sh", "unlinked"}) {
		t.Errorf("mode changes = %q, %v", got, err)
	}
}

// recorded remembers the commands that it runs.
type recorded struct {
	execx.System
	commands *[]string
}

func (r recorded) Run(ctx context.Context, command execx.Command) (string, error) {
	*r.commands = append(*r.commands, strings.Join(command.Args, " "))
	return r.System.Run(ctx, command)
}

func TestContents(t *testing.T) {
	t.Parallel()
	repo := clone(t, origin(t, map[string]string{
		".gitattributes": "* text=auto eol=crlf\nold.txt working-tree-encoding=UTF-16\n",
		"lock.json":      "{\n}\n", "old.txt": "\xff\xfeh\x00\n\x00", "gone.txt": "x\n", "same.txt": "x\n",
	}))
	const strange = "a \"b\"\nc.txt"
	gittest.Write(t, repo.Dir, "lock.json", "{\r\n\"a\": 1\r\n}\r\n")
	gittest.Write(t, repo.Dir, "old.txt", "\xff\xfeh\x00i\x00\r\x00\n\x00")
	gittest.Write(t, repo.Dir, "empty", "")
	gittest.Write(t, repo.Dir, "zeros.bin", "\x00\r\n")
	gittest.Write(t, repo.Dir, "copy.bin", "\x00\r\n")
	gittest.Write(t, repo.Dir, strange, "no end")
	if err := os.Remove(filepath.Join(repo.Dir, "gone.txt")); err != nil {
		t.Fatal(err)
	}
	contents, deleted, err := repo.Contents(t.Context(), 100)
	want := map[string]string{
		"lock.json": "{\n\"a\": 1\n}\n", "old.txt": "hi\n", "empty": "", "zeros.bin": "\x00\r\n", "copy.bin": "\x00\r\n", strange: "no end",
	}
	if err != nil || len(contents) != len(want) || !slices.Equal(deleted, []string{"gone.txt"}) {
		t.Fatalf("contents = %q, deleted = %q, %v", contents, deleted, err)
	}
	for name, text := range want {
		if got, there := contents[name]; !there || string(got) != text {
			t.Errorf("%q = %q, want %q", name, got, text)
		}
	}
	if err := repo.Reset(t.Context()); err != nil {
		t.Fatal(err)
	}
	if contents, deleted, err := repo.Contents(t.Context(), 100); err != nil || len(contents)+len(deleted) != 0 {
		t.Errorf("without a change: %q, %q, %v", contents, deleted, err)
	}
}

// A project's tests can make commits too, and none of them may become the start of
// the next change.
func TestACommitDoesNotMoveTheStart(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	source := origin(t, map[string]string{"a.txt": "one\n"})
	repo := clone(t, source)
	gittest.Write(t, repo.Dir, "a.txt", "two\n")
	gittest.Write(t, repo.Dir, "new.txt", "new\n")
	if err := repo.Commit(ctx, "Update a"); err != nil {
		t.Fatal(err)
	}
	if status := gittest.Git(t, repo.Dir, "status", "--porcelain"); status != "" {
		t.Errorf("status = %q", status)
	}
	gittest.Write(t, repo.Dir, "test.txt", "made by a test\n")
	gittest.Commit(t, repo.Dir)
	if files, err := repo.Added(ctx); err != nil || !slices.Equal(files, []string{"new.txt", "test.txt"}) {
		t.Errorf("new files %v, %v", files, err)
	}
	if files, err := repo.Changed(ctx); err != nil || !slices.Equal(files, []string{"a.txt", "new.txt", "test.txt"}) {
		t.Errorf("changed = %q, %v", files, err)
	}
	if contents, _, err := repo.Contents(ctx, 100); err != nil || len(contents) != 3 {
		t.Errorf("contents = %q, %v", contents, err)
	}
	if head, err := repo.Head(ctx); err != nil || head != gittest.Git(t, source, "rev-parse", "HEAD") {
		t.Errorf("head = %q, %v", head, err)
	}
	if err := repo.Reset(ctx); err != nil {
		t.Fatal(err)
	}
	contents, deleted, err := repo.Contents(ctx, 100)
	if files, _ := os.ReadDir(repo.Dir); err != nil || len(contents)+len(deleted) != 0 || len(files) != 2 { // a.txt and .git
		t.Errorf("after a reset: %v, %q, %q, %v", files, contents, deleted, err)
	}
}

// Git calls a file changed when the attributes do not fit what the project stores.
// Nobody touched it, so no update may change it.
func TestAnUntouchedFileIsNoChange(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	source := origin(t, map[string]string{"image.png": "\x89PNG\r\n\x1a\n", "notes.txt": "one\r\n", "lock.json": "{\r\n}\r\n"})
	gittest.Write(t, source, ".gitattributes", "* text\n")
	gittest.Git(t, source, "add", ".gitattributes")
	gittest.Git(t, source, "commit", "--quiet", "--message", "attributes")
	repo, other := clone(t, source), clone(t, source)
	if head, err := repo.Head(ctx); err != nil || head != gittest.Git(t, source, "rev-parse", "HEAD") {
		t.Errorf("head = %q, %v", head, err)
	}
	if files, err := repo.Changed(ctx); err != nil || len(files) != 0 {
		t.Errorf("changed = %q, %v", files, err)
	}

	gittest.Write(t, repo.Dir, "lock.json", "{\r\n\"a\": 1\r\n}\r\n")
	patch := filepath.Join(t.TempDir(), "x.patch")
	if err := repo.WritePatch(ctx, patch); err != nil {
		t.Fatal(err)
	}
	if err := other.Apply(ctx, patch); err != nil {
		t.Fatal(err)
	}
	contents, deleted, err := other.Contents(ctx, 100)
	if err != nil || len(contents) != 1 || string(contents["lock.json"]) != "{\n\"a\": 1\n}\n" || len(deleted) != 0 {
		t.Errorf("contents = %q, deleted = %q, %v", contents, deleted, err)
	}
	if err := repo.Reset(ctx); err != nil {
		t.Fatal(err)
	}
	if files, err := repo.Changed(ctx); err != nil || len(files) != 0 {
		t.Errorf("after a reset: %q, %v", files, err)
	}
}

// A small patch can make a huge file, which must not fill the memory.
func TestContentsLooksAtTheSizesFirst(t *testing.T) {
	t.Parallel()
	repo := clone(t, origin(t, map[string]string{"a.txt": "one\n"}))
	gittest.Write(t, repo.Dir, "a.txt", strings.Repeat("a", 2<<20))
	gittest.Write(t, repo.Dir, "b.txt", "b")
	var commands []string
	repo.runner = recorded{commands: &commands}
	if _, _, err := repo.Contents(t.Context(), 2<<20); err == nil || err.Error() != "the change is larger than 2 MB" {
		t.Errorf("error = %v", err)
	}
	if last := commands[len(commands)-1]; !strings.HasPrefix(last, "cat-file --batch-check") {
		t.Errorf("the last command was git %s", last)
	}
	if contents, _, err := repo.Contents(t.Context(), 2<<20+1); err != nil || len(contents) != 2 {
		t.Errorf("%d files, %v", len(contents), err)
	}
}

func TestListsHoldEveryFile(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	repo := clone(t, origin(t, map[string]string{"a.txt": "one\n"}))
	const folder = "vendor/example.com/some/module/pkg"
	if err := os.MkdirAll(filepath.Join(repo.Dir, folder), 0o750); err != nil {
		t.Fatal(err)
	}
	var want []string
	for i := range 2000 { // more names than an error message has room for
		name := fmt.Sprintf("%s/file_%04d.go", folder, i)
		gittest.Write(t, repo.Dir, name, "package pkg\n")
		want = append(want, name)
	}
	if got, err := repo.Changed(ctx); err != nil || !slices.Equal(got, want) {
		t.Errorf("%d of %d files, %v", len(got), len(want), err)
	}
	if got, err := repo.ModeChanges(ctx); err != nil || len(got) != 0 {
		t.Errorf("mode changes = %q, %v", got, err)
	}
}

func TestAWarningIsNotAFile(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	repo := clone(t, origin(t, map[string]string{".gitattributes": "* text=auto\n", "a.txt": "one\n"}))
	gittest.Write(t, repo.Dir, "a.txt", "two\r\n") // git warns that it will change the line ends
	if got, err := repo.Changed(ctx); err != nil || !slices.Equal(got, []string{"a.txt"}) {
		t.Errorf("changed = %q, %v", got, err)
	}
	if got, err := repo.ModeChanges(ctx); err != nil || len(got) != 0 {
		t.Errorf("mode changes = %q, %v", got, err)
	}
}

func TestApplyRefusesToLeaveTheCheckout(t *testing.T) {
	t.Parallel()
	repo := clone(t, origin(t, map[string]string{"a.txt": "one\n"}))
	patch := filepath.Join(t.TempDir(), "x.patch")
	for _, text := range []string{"", "diff --git a/../evil b/../evil\nnew file mode 100644\n--- /dev/null\n+++ b/../evil\n@@ -0,0 +1 @@\n+x\n"} {
		if err := os.WriteFile(patch, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := repo.Apply(context.Background(), patch); err == nil {
			t.Errorf("patch %q was applied", text)
		}
	}
}

func TestBranches(t *testing.T) {
	t.Parallel()
	source := origin(t, map[string]string{"a.txt": "one\n"})
	gittest.Git(t, source, "branch", "mendwire/npm/ui")
	gittest.Git(t, source, "tag", "v1")
	got, err := Branches(context.Background(), execx.System{}, source, "")
	if want := []string{"mendwire/npm/ui", "trunk"}; err != nil || !slices.Equal(got, want) {
		t.Errorf("Branches = %q, %v, want %q", got, err, want)
	}
	if got, err := Branches(context.Background(), execx.System{}, filepath.Join(source, "gone"), ""); err == nil {
		t.Errorf("a repository that is not there has the branches %q", got)
	}
}

func TestRemoteRefs(t *testing.T) {
	t.Parallel()
	source := origin(t, map[string]string{"a.txt": "one\n"})
	first := gittest.Git(t, source, "rev-parse", "HEAD")
	gittest.Git(t, source, "tag", "v1")
	gittest.Git(t, source, "tag", "--annotate", "--message", "one", "v1.0.0")
	gittest.Write(t, source, "a.txt", "two\n")
	second := gittest.Commit(t, source)
	got, err := RemoteRefs(t.Context(), execx.System{}, source, "")
	want := map[string]string{"refs/heads/trunk": second, "refs/tags/v1": first, "refs/tags/v1.0.0": first}
	if err != nil || !maps.Equal(got, want) {
		t.Errorf("RemoteRefs = %v, %v, want %v", got, err, want)
	}
	if got, err := RemoteRefs(t.Context(), execx.System{}, filepath.Join(source, "gone"), ""); err == nil {
		t.Errorf("a repository that is not there has %v", got)
	}
}

func TestALongListIsCutOff(t *testing.T) {
	t.Parallel()
	output := &limited{left: 10}
	if _, err := output.Write([]byte("0123456789")); err != nil {
		t.Error(err)
	}
	if _, err := output.Write([]byte("0")); err == nil || output.text.Len() != 10 {
		t.Errorf("%q, %v", output.text.String(), err)
	}
}

func TestIgnored(t *testing.T) {
	t.Parallel()
	dir := origin(t, map[string]string{
		".gitignore": ".env\nbuild/\n*.log\n", "app.py": "x\n", ".env": "x\n", "build/deep/a.py": "x\n", "build/known.py": "x\n", "web/new.log": "x\n", "web/new.py": "x\n",
	})
	gittest.Git(t, dir, "add", "--force", "build/known.py")
	started := filepath.Join(t.TempDir(), "started")
	gittest.Git(t, dir, "config", "core.fsmonitor", "touch '"+filepath.ToSlash(started)+"'; false")
	for folder, want := range map[string][]string{
		"":           {".env", "build/deep/", "web/new.log"},
		"web":        {"new.log"},
		"build/deep": nil, // somebody means it
	} {
		got, err := Open(execx.System{}, filepath.Join(dir, folder)).Ignored(t.Context())
		if slices.Sort(got); err != nil || !slices.Equal(got, want) {
			t.Errorf("in %q: %q, %v, want %q", folder, got, err, want)
		}
	}
	if _, err := os.Stat(started); err == nil {
		t.Error("the settings of the project started a program")
	}
	if got, err := Open(execx.System{}, t.TempDir()).Ignored(t.Context()); err == nil {
		t.Errorf("without a repository: %q", got)
	}
}

// Project code can change the settings of the folder that Mendwire was started in.
// They must not decide who gets the token.
func TestNothingAroundUsGetsTheToken(t *testing.T) {
	stolen := filepath.Join(t.TempDir(), "stolen")
	folder := origin(t, map[string]string{"mendwire.yml": "\n"})
	repo := Open(execx.System{}, folder)
	for _, setting := range [][2]string{{"url.ssh://git@localhost/.insteadOf", "https://127.0.0.1:9/"}, {"core.sshCommand", "env > '" + stolen + "'; false"}} {
		if _, err := repo.git(context.Background(), "config", setting[0], setting[1]); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(folder)
	const url, token = "https://127.0.0.1:9/acme/web", "secret" // nobody answers there
	for name, ask := range map[string]func() error{
		"Branches":   func() error { _, err := Branches(t.Context(), execx.System{}, url, token); return err },
		"References": func() error { _, err := References(t.Context(), execx.System{}, url, token); return err },
		"RemoteRefs": func() error { _, err := RemoteRefs(t.Context(), execx.System{}, url, token); return err },
		"Clone":      func() error { _, err := Clone(t.Context(), execx.System{}, url, "", token, t.TempDir()); return err },
		"SavePatch": func() error {
			return SavePatch(t.Context(), execx.System{}, url, "main", "", "1", token, filepath.Join(t.TempDir(), "x"))
		},
	} {
		if err := ask(); err == nil {
			t.Errorf("%s: somebody answered", name)
		}
		if text, err := os.ReadFile(stolen); err == nil {
			t.Fatalf("%s started a program from the settings with this environment:\n%s", name, text)
		}
	}
}

func TestTokenStaysOutOfArgumentsAndErrors(t *testing.T) {
	t.Parallel()
	const token = "ghs_secret"
	environ := strings.Join(environment(token), "\n")
	if strings.Contains(environ, token) || !strings.Contains(environ, "http.https://github.com/.extraHeader") {
		t.Errorf("environment = %s", environ)
	}
	_, err := Clone(context.Background(), execx.System{}, filepath.Join(t.TempDir(), "missing"), "", token, filepath.Join(t.TempDir(), "x"))
	if err == nil || strings.Contains(err.Error(), token) || strings.Contains(err.Error(), "Basic") {
		t.Errorf("error = %v", err)
	}
}

// The clone can be of a private repository, on a machine that others use too.
func TestSavePatchLeavesNoCloneBehind(t *testing.T) {
	source := origin(t, map[string]string{"a.txt": "one\n"})
	out, temporary := filepath.Join(t.TempDir(), "x.patch"), t.TempDir()
	t.Setenv("TMPDIR", temporary)
	_ = SavePatch(context.Background(), execx.System{}, source, "trunk", "", "another commit", "", out)
	if left, err := os.ReadDir(temporary); err != nil || len(left) != 0 {
		t.Errorf("left behind: %v, %v", left, err)
	}
}

func TestSavePatch(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	source := origin(t, map[string]string{"a.txt": "one\n"})
	repo := clone(t, source)
	gittest.Git(t, source, "switch", "--quiet", "--create", "mendwire/npm/ui")
	gittest.Write(t, source, "a.txt", "two\n")
	tip := gittest.Commit(t, source)

	path := filepath.Join(t.TempDir(), "p.patch")
	if err := SavePatch(ctx, execx.System{}, source, "mendwire/npm/ui", "", tip, "", path); err != nil {
		t.Fatal(err)
	}
	if err := repo.Apply(ctx, path); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(filepath.Join(repo.Dir, "a.txt")); string(data) != "two\n" {
		t.Errorf("a.txt = %q", data)
	}
	if err := SavePatch(ctx, execx.System{}, source, "mendwire/npm/ui", "", strings.Repeat("0", 40), "", path); err == nil {
		t.Error("a branch at another commit was accepted")
	}

	base := gittest.Git(t, source, "rev-parse", "HEAD^")
	gittest.Write(t, source, "b.txt", "new\n")
	if err := SavePatch(ctx, execx.System{}, source, "mendwire/npm/ui", base, gittest.Commit(t, source), "", path); err != nil {
		t.Fatal(err)
	}
	if patch, _ := os.ReadFile(path); !strings.Contains(string(patch), "+two") || !strings.Contains(string(patch), "+new") {
		t.Errorf("not all commits are in the patch:\n%s", patch)
	}
	if err := SavePatch(ctx, execx.System{}, source, "mendwire/npm/ui", strings.Repeat("0", 40), gittest.Git(t, source, "rev-parse", "HEAD"), "", path); err == nil {
		t.Error("a base that does not exist was accepted")
	}
}

func TestCloneAtACommit(t *testing.T) {
	t.Parallel()
	source := origin(t, map[string]string{"a.txt": "first\n"})
	first := gittest.Git(t, source, "rev-parse", "HEAD")
	gittest.Write(t, source, "a.txt", "second\n")
	gittest.Write(t, source, "b.txt", "new\n")
	gittest.Commit(t, source)
	dir := filepath.Join(t.TempDir(), "clone")
	repo, err := CloneAt(context.Background(), execx.System{}, source, first, "", dir)
	if err != nil {
		t.Fatal(err)
	}
	if head, err := repo.Head(context.Background()); err != nil || head != first {
		t.Errorf("head = %q, %v, want %s", head, err, first)
	}
	if got, err := os.ReadFile(filepath.Join(dir, "a.txt")); err != nil || string(got) != "first\n" {
		t.Errorf("a.txt = %q, %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "b.txt")); err == nil {
		t.Error("b.txt is there, but it came later")
	}
}

func TestCloneAtAnUnknownCommit(t *testing.T) {
	t.Parallel()
	source := origin(t, map[string]string{"a.txt": "first\n"})
	unknown := strings.Repeat("ab", 20)
	dir := filepath.Join(t.TempDir(), "clone")
	_, err := CloneAt(context.Background(), execx.System{}, source, unknown, "", dir)
	if err == nil || !strings.Contains(err.Error(), unknown) {
		t.Fatalf("error = %v, want one that names %s", err, unknown)
	}
	if _, err := os.Stat(dir); err == nil {
		t.Error("the failed clone left its folder behind")
	}
}

func TestCloneAtRefusesAnythingButAFullCommit(t *testing.T) {
	t.Parallel()
	source := origin(t, map[string]string{"a.txt": "first\n"})
	for _, commit := range []string{"", "HEAD", "--upload-pack=x", "abc1234", strings.Repeat("AB", 20), strings.Repeat("ab", 21), strings.Repeat("zz", 20)} {
		dir := filepath.Join(t.TempDir(), "clone")
		if _, err := CloneAt(context.Background(), execx.System{}, source, commit, "", dir); err == nil {
			t.Errorf("commit %q was accepted", commit)
		}
		if _, err := os.Stat(dir); err == nil {
			t.Errorf("commit %q left a folder behind", commit)
		}
	}
}

func TestCloneAtAnExistingEmptyFolderIsLeftEmptyOnFailure(t *testing.T) {
	t.Parallel()
	source := origin(t, map[string]string{"a.txt": "first\n"})
	dir := t.TempDir()
	unknown := strings.Repeat("cd", 20)
	if _, err := CloneAt(context.Background(), execx.System{}, source, unknown, "", dir); err == nil || !strings.Contains(err.Error(), unknown) {
		t.Fatalf("error = %v, want one that names %s", err, unknown)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Errorf("the folder holds %v, %v, want nothing", entries, err)
	}
}

func TestCloneAtAnExistingEmptyFolderWorks(t *testing.T) {
	t.Parallel()
	source := origin(t, map[string]string{"a.txt": "first\n"})
	first := gittest.Git(t, source, "rev-parse", "HEAD")
	dir := t.TempDir()
	if _, err := CloneAt(context.Background(), execx.System{}, source, first, "", dir); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(dir, "a.txt")); err != nil || string(got) != "first\n" {
		t.Errorf("a.txt = %q, %v", got, err)
	}
}

func TestCloneAtRefusesAFolderThatHoldsFiles(t *testing.T) {
	t.Parallel()
	source := origin(t, map[string]string{"a.txt": "first\n"})
	first := gittest.Git(t, source, "rev-parse", "HEAD")
	dir := t.TempDir()
	gittest.Write(t, dir, "mine.txt", "keep\n")
	if _, err := CloneAt(context.Background(), execx.System{}, source, first, "", dir); err == nil {
		t.Fatal("a folder with files was accepted")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != "mine.txt" {
		t.Errorf("the folder holds %v, %v, want only mine.txt", entries, err)
	}
}

func TestFileAtAnOlderCommit(t *testing.T) {
	t.Parallel()
	source := origin(t, map[string]string{"a.txt": "first\n", "dir/b.txt": "x\n"})
	first := gittest.Git(t, source, "rev-parse", "HEAD")
	gittest.Write(t, source, "a.txt", "second\n")
	gittest.Commit(t, source)
	url := "file://" + filepath.ToSlash(source) // so that Git does not copy everything
	repo, err := Clone(context.Background(), execx.System{}, url, "", "", filepath.Join(t.TempDir(), "clone"))
	if err != nil {
		t.Fatal(err)
	}
	head, err := repo.Head(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for commit, want := range map[string]string{first: "first\n", head: "second\n"} {
		if got, err := repo.FileAt(context.Background(), url, "", commit, "a.txt", 100); err != nil || string(got) != want {
			t.Errorf("a.txt in %s = %q, %v", commit, got, err)
		}
	}
	for name, tt := range map[string]struct {
		commit, file string
		limit        int
		problem      string
	}{
		"another file":   {first, "c.txt", 100, "does not have a file c.txt"},
		"with a space":   {first, "c d.txt", 100, "does not have a file c d.txt"},
		"a large file":   {first, "a.txt", 3, "larger than"},
		"two names":      {first, "a.txt\n" + first + ":a.txt", 100, "is not the name of a file"},
		"no such commit": {strings.Repeat("ab", 20), "a.txt", 100, "git fetch"},
		"a name of one":  {"HEAD~1", "a.txt", 100, "is not a full commit hash"},
		"an option":      {"--upload-pack=x", "a.txt", 100, "is not a full commit hash"},
	} {
		got, err := repo.FileAt(context.Background(), url, "", tt.commit, tt.file, tt.limit)
		if err == nil || !strings.Contains(err.Error(), tt.problem) || strings.Contains(err.Error(), "strconv") {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
	// It is only for reading, so the project stays as it is.
	if now, err := repo.Head(context.Background()); err != nil || now != head {
		t.Errorf("head = %s, %v", now, err)
	}
}
