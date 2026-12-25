// Package gitx runs the few git operations Mendwire needs. Credentials are
// passed to single commands through the environment, so they never appear in
// arguments, in the repository's configuration or in error messages.
package gitx

import (
	"cmp"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/execx"
)

const networkTimeout = 10 * time.Minute

// Repo is a checkout.
type Repo struct {
	Dir    string
	runner execx.Runner
	// head is the project's commit, and base the one that changes are compared
	// with, whatever commits the project's tests make. Both are empty for a
	// checkout that someone else made.
	head, base string
}

// Open returns the checkout in dir.
func Open(runner execx.Runner, dir string) *Repo { return &Repo{Dir: dir, runner: runner} }

// Inside returns the path of an absolute folder in its repository, with slashes,
// or "" for the top and for a folder that is in none. It does not need git, and
// neither does actions/checkout: without git, it makes no .git in the workspace.
func Inside(dir, workspace string) string {
	inside := ""
	for {
		if _, err := os.Lstat(filepath.Join(dir, ".git")); err == nil || dir == workspace {
			return inside
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return ""
		}
		dir, inside = parent, path.Join(filepath.Base(dir), inside)
	}
}

// Clone makes a shallow clone of one branch, or of the default branch when
// branch is empty. The token may be empty for public repositories.
func Clone(ctx context.Context, runner execx.Runner, url, branch, token, dir string) (*Repo, error) {
	repo, err := cloneWith(ctx, runner, url, branch, token, dir, "--depth", "1")
	if err != nil {
		return nil, err
	}
	if repo.head, err = repo.Head(ctx); err != nil {
		return nil, err
	}
	repo.base = repo.head
	return repo, repo.normalize(ctx)
}

// CloneAt makes a shallow checkout of one commit, which must be the full
// 40-character hash in lower case. It fails with an error that names the commit
// when the remote no longer has it. Like Clone, it needs a folder that is absent
// or empty, and on failure it leaves the folder absent or empty again. The token
// may be empty for public repositories.
func CloneAt(ctx context.Context, runner execx.Runner, url, commit, token, dir string) (repo *Repo, err error) {
	if !fullCommit.MatchString(commit) {
		return nil, fmt.Errorf("clone %s: %q is not a full commit hash", url, commit)
	}
	undo, err := claim(dir)
	if err != nil {
		return nil, fmt.Errorf("clone %s at %s: %w", url, commit, err)
	}
	defer func() {
		if err != nil {
			undo()
		}
	}()
	repo = Open(runner, dir)
	if _, err := repo.git(ctx, "init", "--quiet"); err != nil {
		return nil, fmt.Errorf("clone %s at %s: %w", url, commit, err)
	}
	output, err := runner.Run(ctx, execx.Command{
		Dir: dir, Name: "git", Env: environment(token), Timeout: networkTimeout,
		Args: []string{"fetch", "--quiet", "--depth", "1", "--no-tags", "--", url, commit},
	})
	if err != nil {
		return nil, fmt.Errorf("clone %s at %s: %w%s", url, commit, err, detail(output))
	}
	if _, err := repo.git(ctx, "checkout", "--quiet", "--detach", "FETCH_HEAD"); err != nil {
		return nil, fmt.Errorf("clone %s at %s: %w", url, commit, err)
	}
	if repo.head, err = repo.Head(ctx); err != nil {
		return nil, fmt.Errorf("clone %s at %s: %w", url, commit, err)
	}
	if repo.head != commit {
		return nil, fmt.Errorf("clone %s at %s: got %s", url, commit, repo.head)
	}
	repo.base = repo.head
	if err = repo.normalize(ctx); err != nil {
		return nil, fmt.Errorf("clone %s at %s: %w", url, commit, err)
	}
	return repo, nil
}

// claim makes sure dir is absent or empty, like git clone does, and makes it.
// The function it returns takes back what was done: it removes dir when claim
// made it, and empties it when it was there before.
func claim(dir string) (undo func(), err error) {
	entries, err := os.ReadDir(dir)
	switch {
	case errors.Is(err, os.ErrNotExist):
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, err
		}
		return func() { _ = os.RemoveAll(dir) }, nil
	case err != nil:
		return nil, err
	case len(entries) > 0:
		return nil, fmt.Errorf("%s is not empty", dir)
	}
	return func() {
		left, _ := os.ReadDir(dir)
		for _, entry := range left {
			_ = os.RemoveAll(filepath.Join(dir, entry.Name()))
		}
	}, nil
}

// fullCommit matches a commit hash that is written out whole, in lower case.
var fullCommit = regexp.MustCompile(`^[0-9a-f]{40}$`)

// normalize commits, in this clone only, the files that git would store in
// another way than the project did, such as one with Windows line ends when the
// attributes call it a text. Git says that these changed, although nobody touched
// them, so every update would change them too.
func (r *Repo) normalize(ctx context.Context) error {
	_, _ = r.git(ctx, "add", "--renormalize", ".") // a scan does not need it, and an update will say what is wrong
	files, err := r.git(ctx, "diff", "--cached", "--name-only", r.base)
	if err != nil || files == "" {
		return err
	}
	if err := r.commit(ctx, "Store the files as the attributes say"); err != nil {
		return err
	}
	made, err := r.git(ctx, "rev-parse", "HEAD")
	r.base = strings.TrimSpace(made)
	return err
}

// Commit commits the change in this clone only. Tests often ask git whether they
// changed a file, and must not find the change itself. Reset takes it back.
func (r *Repo) Commit(ctx context.Context, message string) error {
	if _, err := r.git(ctx, "add", "--all"); err != nil {
		return err
	}
	return r.commit(ctx, message)
}

func (r *Repo) commit(ctx context.Context, message string) error {
	const name, address = "Mendwire", "mendwire@localhost"
	author := []string{"GIT_AUTHOR_NAME=" + name, "GIT_AUTHOR_EMAIL=" + address, "GIT_COMMITTER_NAME=" + name, "GIT_COMMITTER_EMAIL=" + address}
	_, err := r.gitWith(ctx, append(environment(""), author...), "commit", "--quiet", "--allow-empty", "--message", message)
	return err
}

func cloneWith(ctx context.Context, runner execx.Runner, url, branch, token, dir string, options ...string) (*Repo, error) {
	args := slices.Concat([]string{"clone", "--quiet", "--single-branch", "--no-tags"}, options)
	if branch != "" {
		args = append(args, "--branch", branch)
	}
	output, err := runner.Run(ctx, execx.Command{
		Name: "git", Args: append(args, "--", url, dir), Env: environment(token), Timeout: networkTimeout,
	})
	if err != nil {
		return nil, fmt.Errorf("clone %s: %w%s", url, err, detail(output))
	}
	return Open(runner, dir), nil
}

// Branches lists the branches of a repository, without a checkout.
func Branches(ctx context.Context, runner execx.Runner, url, token string) ([]string, error) {
	output, err := listRemote(ctx, runner, url, token, "--heads")
	if err != nil {
		return nil, err
	}
	var branches []string
	for line := range strings.Lines(output) {
		if _, name, found := strings.Cut(strings.TrimSpace(line), "\trefs/heads/"); found {
			branches = append(branches, name)
		}
	}
	return branches, nil
}

// RemoteRefs returns the commit of each branch and tag of a repository, such as
// "refs/tags/v1". An annotated tag is an object of its own, and this returns the
// commit behind it.
func RemoteRefs(ctx context.Context, runner execx.Runner, url, token string) (map[string]string, error) {
	output, err := listRemote(ctx, runner, url, token, "--heads", "--tags")
	if err != nil {
		return nil, err
	}
	references := map[string]string{}
	for line := range strings.Lines(output) {
		commit, name, found := strings.Cut(strings.TrimSpace(line), "\t")
		name, behind := strings.CutSuffix(name, "^{}")
		if _, known := references[name]; found && (behind || !known) {
			references[name] = commit
		}
	}
	return references, nil
}

// maxReferences is how long the list of a repository's branches and tags may be.
const maxReferences = 32 << 20

func listRemote(ctx context.Context, runner execx.Runner, url, token string, kinds ...string) (string, error) {
	output := &limited{left: maxReferences}
	messages, err := runner.Run(ctx, execx.Command{
		Name: "git", Args: slices.Concat([]string{"ls-remote", "--quiet"}, kinds, []string{"--", url}), Timeout: networkTimeout, Stdout: output,
		// Otherwise git reads the settings of the repository around the current folder.
		// Project code can change them, and make git start a program with the token.
		Env: append(environment(token), "GIT_DIR="+os.DevNull),
	})
	if output.left < 0 {
		err = errors.New("there are too many")
	}
	if err != nil {
		return "", fmt.Errorf("list the branches and tags of %s: %w%s", url, err, detail(messages))
	}
	return output.text.String(), nil
}

// limited keeps what a program prints, up to a limit.
type limited struct {
	text strings.Builder
	left int
}

func (l *limited) Write(data []byte) (int, error) {
	if l.left -= len(data); l.left < 0 {
		return 0, errors.New("the output is too long")
	}
	return l.text.Write(data)
}

// environment keeps git away from prompts, hooks, personal settings and work in
// the background.
func environment(token string) []string {
	settings := [][2]string{
		{"core.hooksPath", os.DevNull},
		{"core.fsmonitor", "false"}, // a program that git starts to list files
		{"protocol.ext.allow", "never"},
		{"maintenance.auto", "false"},
		// Git reads these two in the home folder without any setting.
		{"core.excludesFile", os.DevNull},
		{"core.attributesFile", os.DevNull},
	}
	if token != "" {
		basic := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + token))
		settings = append(settings, [2]string{"http.https://github.com/.extraHeader", "Authorization: Basic " + basic})
	}
	env := []string{
		"GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_CONFIG_NOSYSTEM=1", "GIT_LFS_SKIP_SMUDGE=1",
		fmt.Sprintf("GIT_CONFIG_COUNT=%d", len(settings)),
	}
	for i, setting := range settings {
		env = append(env, fmt.Sprintf("GIT_CONFIG_KEY_%d=%s", i, setting[0]), fmt.Sprintf("GIT_CONFIG_VALUE_%d=%s", i, setting[1]))
	}
	return env
}

func detail(output string) string {
	if output = strings.TrimSpace(output); output != "" {
		return ": " + output
	}
	return ""
}

// git returns what a command prints, whole and without git's warnings: callers
// read lists of files from it, and decide by them what a change may touch.
func (r *Repo) git(ctx context.Context, args ...string) (string, error) {
	return r.gitWith(ctx, environment(""), args...)
}

func (r *Repo) gitWith(ctx context.Context, env []string, args ...string) (string, error) {
	var output strings.Builder
	messages, err := r.runner.Run(ctx, execx.Command{Dir: r.Dir, Name: "git", Args: args, Env: env, Stdout: &output})
	if err != nil {
		return "", fmt.Errorf("git %s: %w%s", args[0], err, detail(messages))
	}
	return output.String(), nil
}

// Head returns the project's commit that is checked out.
func (r *Repo) Head(ctx context.Context) (string, error) {
	if r.head != "" {
		return r.head, nil
	}
	output, err := r.git(ctx, "rev-parse", "HEAD")
	return strings.TrimSpace(output), err
}

// start is the commit that changes are compared with.
func (r *Repo) start() string { return cmp.Or(r.base, "HEAD") }

// Branch returns the branch that is checked out.
func (r *Repo) Branch(ctx context.Context) (string, error) {
	output, err := r.git(ctx, "rev-parse", "--abbrev-ref", "HEAD")
	return strings.TrimSpace(output), err
}

// Reset discards every change and commit, but keeps ignored files such as
// installed packages.
func (r *Repo) Reset(ctx context.Context) error {
	if _, err := r.git(ctx, "reset", "--quiet", "--hard", r.start()); err != nil {
		return err
	}
	_, err := r.git(ctx, "clean", "--quiet", "-ffd")
	return err
}

// DeleteIgnored deletes the files that Git ignores, such as installed packages.
func (r *Repo) DeleteIgnored(ctx context.Context) error {
	_, err := r.git(ctx, "clean", "--quiet", "-ffdX")
	return err
}

// Ignored lists the files and folders that Git ignores and does not know. It is
// empty when the checkout is itself in an ignored folder, because then somebody
// means that folder. Without a repository, there is an error.
func (r *Repo) Ignored(ctx context.Context) ([]string, error) {
	if _, err := r.git(ctx, "check-ignore", "--quiet", "."); err == nil {
		return nil, nil
	}
	output, err := r.git(ctx, "ls-files", "--others", "--ignored", "--exclude-standard", "--directory", "-z")
	return strings.FieldsFunc(output, func(char rune) bool { return char == 0 }), err
}

// SavePatch writes what a branch changes since a commit under it, or what its last
// commit changes when base is empty. It fails when the branch is at another commit. It
// uses a clone of its own, because it needs the token: project code can change the
// settings of a checkout it ran in, and make git start any program.
func SavePatch(ctx context.Context, runner execx.Runner, url, branch, base, commit, token, path string) error {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "mendwire-branch-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	repo, err := cloneWith(ctx, runner, url, branch, token, dir, "--bare", "--depth", "2")
	if err != nil {
		return err
	}
	tip, err := repo.Head(ctx)
	if err != nil {
		return err
	}
	if tip != commit {
		return fmt.Errorf("%s is at %s, not at %s", branch, tip, commit)
	}
	if base == "" {
		base = "HEAD^"
	} else if output, err := runner.Run(ctx, execx.Command{ // the branch can have more commits than one
		Dir: dir, Name: "git", Env: environment(token), Timeout: networkTimeout,
		Args: []string{"fetch", "--quiet", "--depth", "1", "--no-tags", "--", url, base},
	}); err != nil {
		return fmt.Errorf("fetch %s at %s: %w%s", url, base, err, detail(output))
	}
	_, err = repo.git(ctx, slices.Concat([]string{"diff"}, patchOptions, []string{"--output=" + absolute, base, "HEAD"})...)
	return err
}

// Apply applies a patch to the checkout.
func (r *Repo) Apply(ctx context.Context, path string) error {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	if info, err := os.Stat(absolute); err != nil {
		return err
	} else if info.Size() == 0 {
		return errors.New("the patch is empty")
	}
	_, err = r.git(ctx, "apply", "--whitespace=nowarn", "--", absolute)
	return err
}
