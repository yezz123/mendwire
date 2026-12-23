package gitx

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// Reasons why there is no older version to compare with.
var (
	ErrOtherCommit = errors.New("another commit is checked out")
	ErrShallow     = errors.New("the older commit was not fetched")
	ErrSubmodule   = errors.New("the folder belongs to a submodule")
)

// anyOwner is for a checkout that someone else made. In a container job it can
// belong to another user, and git refuses to work there otherwise. Git before 2.38
// takes this setting only from a file, so there is one next to the tree.
func anyOwner(tree string) (env []string, err error) {
	settings := tree + ".gitconfig"
	return append(environment(""), "GIT_CONFIG_GLOBAL="+settings), os.WriteFile(settings, []byte("[safe]\n\tdirectory = *\n"), 0o600)
}

// Before checks out an older commit, such as HEAD^1, as a second working tree in
// the folder tree. The commit head has to be the current one, or the two versions
// would not belong together. Before returns the folder in the tree that matches
// Dir, which can be missing. RemoveTree deletes the tree.
func (r *Repo) Before(ctx context.Context, head, older, tree string) (string, error) {
	env, err := anyOwner(tree)
	if err != nil {
		return "", err
	}
	outer, err := r.gitWith(ctx, env, "rev-parse", "--show-superproject-working-tree")
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(outer) != "" {
		return "", ErrSubmodule
	}
	current, err := r.gitWith(ctx, env, "rev-parse", "HEAD")
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(current) != head {
		return "", ErrOtherCommit
	}
	if _, err := r.gitWith(ctx, env, "rev-parse", "--quiet", "--verify", older+"^{tree}"); err != nil {
		return "", ErrShallow
	}
	inside, err := r.gitWith(ctx, env, "rev-parse", "--show-prefix")
	if err != nil {
		return "", err
	}
	if _, err := r.gitWith(ctx, env, "worktree", "add", "--quiet", "--detach", tree, older); err != nil {
		return "", err
	}
	return filepath.Join(tree, filepath.FromSlash(strings.TrimRight(inside, "\r\n"))), nil
}

// RemoveTree deletes a second working tree.
func (r *Repo) RemoveTree(ctx context.Context, tree string) error {
	env, err := anyOwner(tree)
	if err != nil {
		return err
	}
	_, err = r.gitWith(ctx, env, "worktree", "remove", "--force", tree)
	return err
}
