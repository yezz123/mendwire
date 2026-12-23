package gitx

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
)

// Reasons why there is no state before a merge.
var (
	ErrNoMerge = errors.New("the current commit is not a merge")
	ErrShallow = errors.New("the commit before the merge was not fetched")
)

// anyOwner is for a checkout that someone else made. In a container job it can
// belong to another user, and git refuses to work there otherwise.
var anyOwner = environment("", [2]string{"safe.directory", "*"})

// BeforeMerge checks out what the current commit was merged into, its first
// parent, as a second working tree in the folder tree. It returns the folder in
// it that matches Dir, which can be missing. RemoveTree deletes it again.
func (r *Repo) BeforeMerge(ctx context.Context, tree string) (string, error) {
	commit, err := r.gitWith(ctx, anyOwner, "cat-file", "commit", "HEAD")
	if err != nil {
		return "", err
	}
	header, _, _ := strings.Cut(commit, "\n\n") // the message can say anything
	if strings.Count(header, "\nparent ") < 2 {
		return "", ErrNoMerge
	}
	if _, err := r.gitWith(ctx, anyOwner, "rev-parse", "--quiet", "--verify", "HEAD^1^{tree}"); err != nil {
		return "", ErrShallow
	}
	inside, err := r.gitWith(ctx, anyOwner, "rev-parse", "--show-prefix")
	if err != nil {
		return "", err
	}
	if _, err := r.gitWith(ctx, anyOwner, "worktree", "add", "--quiet", "--detach", tree, "HEAD^1"); err != nil {
		return "", err
	}
	return filepath.Join(tree, filepath.FromSlash(strings.TrimRight(inside, "\r\n"))), nil
}

// RemoveTree deletes a second working tree.
func (r *Repo) RemoveTree(ctx context.Context, tree string) error {
	_, err := r.gitWith(ctx, anyOwner, "worktree", "remove", "--force", tree)
	return err
}
