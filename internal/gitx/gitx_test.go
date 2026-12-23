package gitx

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/execx"
)

// origin creates a repository with one commit and returns its path.
func origin(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, text := range files {
		full := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{
		{"init", "--quiet", "--initial-branch", "trunk"},
		{"add", "--all"},
		{"-c", "user.name=t", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "first"},
	} {
		command := exec.Command("git", args...)
		command.Dir = dir
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, output)
		}
	}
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

func put(t *testing.T, repo *Repo, name, text string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(repo.Dir, name), []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestPatchRoundTrip(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	source := origin(t, map[string]string{"a.txt": "one\n", "b.bin": "\x00\x01", ".gitignore": "ignored/\n"})
	repo := clone(t, source)
	if branch, err := repo.Branch(ctx); err != nil || branch != "trunk" {
		t.Errorf("branch = %q, %v", branch, err)
	}
	put(t, repo, "a.txt", "two \n")
	put(t, repo, "b.bin", "\x00\x02")
	put(t, repo, "new file.txt", "new\n")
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
		put(t, repo, "a.txt", "two\n")
		put(t, repo, "new.txt", "new")
		put(t, repo, "test.log", "ignored")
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
	repo := clone(t, origin(t, map[string]string{"plain.txt": "a", "script.sh": "b", "gone.txt": "c"}))
	if err := os.Chmod(filepath.Join(repo.Dir, "script.sh"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"plain.txt", "gone.txt"} {
		if err := os.Remove(filepath.Join(repo.Dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(repo.Dir, "plain.txt")); err != nil {
		t.Skip(err)
	}
	got, err := repo.ModeChanges(context.Background())
	slices.Sort(got)
	if err != nil || !slices.Equal(got, []string{"plain.txt", "script.sh"}) {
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
	put(t, repo, "lock.json", "{\r\n\"a\": 1\r\n}\r\n")
	put(t, repo, "old.txt", "\xff\xfeh\x00i\x00\r\x00\n\x00")
	put(t, repo, "empty", "")
	put(t, repo, "zeros.bin", "\x00\r\n")
	put(t, repo, "copy.bin", "\x00\r\n")
	put(t, repo, strange, "no end")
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

// A small patch can make a huge file, which must not fill the memory.
func TestContentsLooksAtTheSizesFirst(t *testing.T) {
	t.Parallel()
	repo := clone(t, origin(t, map[string]string{"a.txt": "one\n"}))
	put(t, repo, "a.txt", strings.Repeat("a", 2<<20))
	put(t, repo, "b.txt", "b")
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
		put(t, repo, name, "package pkg\n")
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
	put(t, repo, "a.txt", "two\r\n") // git warns that it will change the line ends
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
	for _, args := range [][]string{{"branch", "mendwire/npm/ui"}, {"tag", "v1"}} {
		command := exec.Command("git", args...)
		command.Dir = source
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, output)
		}
	}
	got, err := Branches(context.Background(), execx.System{}, source, "")
	if want := []string{"mendwire/npm/ui", "trunk"}; err != nil || !slices.Equal(got, want) {
		t.Errorf("Branches = %q, %v, want %q", got, err, want)
	}
	if got, err := Branches(context.Background(), execx.System{}, filepath.Join(source, "gone"), ""); err == nil {
		t.Errorf("a repository that is not there has the branches %q", got)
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
		"Branches": func() error { _, err := Branches(t.Context(), execx.System{}, url, token); return err },
		"Clone":    func() error { _, err := Clone(t.Context(), execx.System{}, url, "", token, t.TempDir()); return err },
		"SavePatch": func() error {
			return SavePatch(t.Context(), execx.System{}, url, "main", "1", token, filepath.Join(t.TempDir(), "x"))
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
	_ = SavePatch(context.Background(), execx.System{}, source, "trunk", "another commit", "", out)
	if left, err := os.ReadDir(temporary); err != nil || len(left) != 0 {
		t.Errorf("left behind: %v, %v", left, err)
	}
}

func TestSavePatch(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	source := origin(t, map[string]string{"a.txt": "one\n"})
	repo := clone(t, source)
	git := func(args ...string) string {
		t.Helper()
		command := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false"}, args...)...)
		command.Dir = source
		output, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, output)
		}
		return strings.TrimSpace(string(output))
	}
	git("switch", "--quiet", "--create", "mendwire/npm/ui")
	if err := os.WriteFile(filepath.Join(source, "a.txt"), []byte("two\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git("commit", "--quiet", "-am", "update")
	tip := git("rev-parse", "HEAD")

	path := filepath.Join(t.TempDir(), "p.patch")
	if err := SavePatch(ctx, execx.System{}, source, "mendwire/npm/ui", tip, "", path); err != nil {
		t.Fatal(err)
	}
	if err := repo.Apply(ctx, path); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(filepath.Join(repo.Dir, "a.txt")); string(data) != "two\n" {
		t.Errorf("a.txt = %q", data)
	}
	if err := SavePatch(ctx, execx.System{}, source, "mendwire/npm/ui", strings.Repeat("0", 40), "", path); err == nil {
		t.Error("a branch at another commit was accepted")
	}
}
