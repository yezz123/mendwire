// Package gitx runs the few git operations Mendwire needs. Credentials are
// passed to single commands through the environment, so they never appear in
// arguments, in the repository's configuration or in error messages.
package gitx

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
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
	return cloneWith(ctx, runner, url, branch, token, dir, "--depth", "1")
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
	var output strings.Builder
	messages, err := runner.Run(ctx, execx.Command{
		Name: "git", Args: []string{"ls-remote", "--quiet", "--heads", "--", url}, Timeout: networkTimeout, Stdout: &output,
		// Otherwise git reads the settings of the repository around the current folder.
		// Project code can change them, and make git start a program with the token.
		Env: append(environment(token), "GIT_DIR="+os.DevNull),
	})
	if err != nil {
		return nil, fmt.Errorf("list the branches of %s: %w%s", url, err, detail(messages))
	}
	var branches []string
	for line := range strings.Lines(output.String()) {
		if _, name, found := strings.Cut(strings.TrimSpace(line), "\trefs/heads/"); found {
			branches = append(branches, name)
		}
	}
	return branches, nil
}

// environment keeps git away from prompts, hooks and personal settings.
func environment(token string) []string {
	settings := [][2]string{{"core.hooksPath", os.DevNull}, {"protocol.ext.allow", "never"}}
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

// Head returns the commit that is checked out.
func (r *Repo) Head(ctx context.Context) (string, error) {
	output, err := r.git(ctx, "rev-parse", "HEAD")
	return strings.TrimSpace(output), err
}

// Branch returns the branch that is checked out.
func (r *Repo) Branch(ctx context.Context) (string, error) {
	output, err := r.git(ctx, "rev-parse", "--abbrev-ref", "HEAD")
	return strings.TrimSpace(output), err
}

// Reset discards every change, but keeps ignored files such as installed
// packages.
func (r *Repo) Reset(ctx context.Context) error {
	if _, err := r.git(ctx, "reset", "--quiet", "--hard", "HEAD"); err != nil {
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

// diff compares the checkout with the commit, including new files.
func (r *Repo) diff(ctx context.Context, options ...string) (string, error) {
	if _, err := r.git(ctx, "add", "--all", "--intent-to-add"); err != nil {
		return "", err
	}
	return r.git(ctx, slices.Concat([]string{"diff"}, options, []string{"HEAD"})...)
}

// Changed lists the files that differ from the commit, including new ones.
func (r *Repo) Changed(ctx context.Context) ([]string, error) {
	output, err := r.diff(ctx, "--name-only", "-z", "--no-renames")
	if err != nil {
		return nil, err
	}
	return strings.FieldsFunc(output, func(c rune) bool { return c == 0 }), nil
}

// patchOptions make a patch complete and the same on every machine.
var patchOptions = []string{"--binary", "--full-index", "--no-color", "--no-ext-diff", "--no-textconv", "--no-renames"}

// WritePatch saves every change as a patch. Git writes the file itself, because
// a patch can be large.
func (r *Repo) WritePatch(ctx context.Context, path string) error {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	_, err = r.diff(ctx, slices.Concat(patchOptions, []string{"--output=" + absolute})...)
	return err
}

// SavePatch writes what the commit at the tip of a branch changes. It fails when
// the branch is at another commit. It uses a clone of its own, because it needs
// the token: project code can change the settings of a checkout it ran in, and
// make git start any program.
func SavePatch(ctx context.Context, runner execx.Runner, url, branch, commit, token, path string) error {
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
	_, err = repo.git(ctx, slices.Concat([]string{"diff"}, patchOptions, []string{"--output=" + absolute, "HEAD^", "HEAD"})...)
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

// ModeChanges lists what a commit through GitHub's API cannot hold: files that
// become executable, links and submodules.
func (r *Repo) ModeChanges(ctx context.Context) ([]string, error) {
	output, err := r.diff(ctx, "--raw", "-z", "--no-renames", "--abbrev=40")
	if err != nil {
		return nil, err
	}
	var changed []string
	fields := strings.Split(output, "\x00")
	for i := 0; i+1 < len(fields); i += 2 {
		modes := strings.Fields(strings.TrimPrefix(fields[i], ":"))
		if len(modes) < 5 {
			return nil, fmt.Errorf("git diff: cannot read %q", fields[i])
		}
		from, to := modes[0], modes[1]
		if to != "000000" && to != "100644" && from != to || to == "120000" || to == "160000" {
			changed = append(changed, fields[i+1])
		}
	}
	return changed, nil
}
