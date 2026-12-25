package gitx

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
)

// ErrNoMain says that nothing tells which branch is the main one.
var ErrNoMain = errors.New("there is no main branch to compare with")

// mainBranches are tried when a clone does not know the default branch of its
// remote.
var mainBranches = []string{"refs/remotes/origin/main", "refs/remotes/origin/master", "refs/heads/main", "refs/heads/master"}

// Fork returns the commit where the current work left the main branch, and the
// name of that branch. On the main branch itself, it is the newest commit that
// the remote has too.
func (r *Repo) Fork(ctx context.Context) (commit, branch string, err error) {
	names := mainBranches
	if name, err := r.offline(ctx, "symbolic-ref", "--quiet", "refs/remotes/origin/HEAD"); err == nil {
		names = append([]string{strings.TrimSpace(name)}, names...)
	}
	for _, name := range names {
		tip, err := r.offline(ctx, "rev-parse", "--quiet", "--verify", name+"^{commit}")
		if err != nil {
			continue
		}
		commit, err := r.offline(ctx, "merge-base", "HEAD", strings.TrimSpace(tip))
		if err != nil {
			return "", "", err
		}
		_, short, _ := strings.Cut(strings.TrimPrefix(name, "refs/"), "/")
		return strings.TrimSpace(commit), short, nil
	}
	return "", "", ErrNoMain
}

// Export writes Dir as it was in a commit into the empty folder into, and needs
// a second folder next to it, with .git at the end of its name. It writes nothing
// when the commit does not have Dir. Unlike Before, it changes nothing in the
// repository, not even for a moment: a person or another agent may be at work
// there. It also starts no program that the settings of the repository name, such
// as a filter, because they can come from a stranger together with the files.
func (r *Repo) Export(ctx context.Context, commit, into string) error {
	inside, err := r.git(ctx, "rev-parse", "--show-prefix")
	if err != nil {
		return err
	}
	folder := commit + ":" + strings.TrimSuffix(strings.TrimRight(inside, "\r\n"), "/")
	tree, err := r.offline(ctx, "rev-parse", "--quiet", "--verify", folder) // the part after the colon is a path, so nothing can follow it
	if err != nil {
		// An empty list says that the commit has no such folder. It is an error when a
		// tree on the way is missing, as in a partial clone.
		listed, err := r.offline(ctx, "ls-tree", "--full-tree", "-d", commit, "--", strings.TrimRight(inside, "\r\n"))
		if err == nil && listed != "" {
			err = errors.New("git cannot read the older files")
		}
		return err
	}
	objects, err := r.git(ctx, "rev-parse", "--git-path", "objects")
	if err != nil {
		return err
	}
	if objects = strings.TrimRight(objects, "\r\n"); !filepath.IsAbs(objects) {
		objects = filepath.Join(r.Dir, objects)
	}
	format, err := r.git(ctx, "rev-parse", "--show-object-format")
	if err != nil {
		return err
	}
	// A repository without settings, which borrows the objects of the other one.
	private := &Repo{Dir: into, runner: r.runner}
	if _, err := private.git(ctx, "init", "--quiet", "--bare", "--template=", "--object-format="+strings.TrimSpace(format), into+".git"); err != nil {
		return err
	}
	env := append(environment(""), noNetwork...)
	env = append(env, "GIT_DIR="+into+".git", "GIT_WORK_TREE="+into, "GIT_OBJECT_DIRECTORY="+objects)
	if _, err := private.gitWith(ctx, env, "read-tree", strings.TrimSpace(tree)); err != nil {
		return err
	}
	_, err = private.gitWith(ctx, env, "checkout-index", "--all", "--quiet")
	return err
}

// noNetwork keeps git from fetching what a partial clone left out. The settings of
// the repository say which program does that. Git before 2.44 only knows the second.
var noNetwork = []string{"GIT_NO_LAZY_FETCH=1", "GIT_ALLOW_PROTOCOL="}

func (r *Repo) offline(ctx context.Context, args ...string) (string, error) {
	return r.gitWith(ctx, append(environment(""), noNetwork...), args...)
}
