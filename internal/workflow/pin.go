package workflow

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/yezz123/mendwire/internal/version"
)

// Pin is one certain state of an action.
type Pin struct {
	Commit string
	// Version is the most exact name of the commit, such as v4.2.2 for v4.
	Version string
}

// maxActions is how many repositories of actions one project may name. Each of
// them costs a request.
const maxActions = 100

// Tags finds out where the tags of actions point. It remembers the answers, so
// the same tag means the same commit in all workflows of a project.
type Tags struct {
	// List returns the commit of each branch and tag of a repository, such as
	// "refs/tags/v1".
	List func(ctx context.Context, repository string) (map[string]string, error)

	known map[string]listed
}

// listed is an answer. A repository that does not answer is asked only once.
type listed struct {
	references map[string]string
	err        error
}

var (
	commitPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)
	numbers       = regexp.MustCompile(`^v?\d+(\.\d+)*$`)
)

// find returns the commit of a tag. A name that is also a branch is refused,
// because then only GitHub knows which one a workflow gets.
func (t *Tags) find(ctx context.Context, repository, tag string) (Pin, error) {
	name := strings.ToLower(repository)
	answer, known := t.known[name]
	if !known {
		if len(t.known) >= maxActions {
			return Pin{}, fmt.Errorf("the workflows use more than %d actions", maxActions)
		}
		answer.references, answer.err = t.List(ctx, repository)
		if t.known == nil {
			t.known = map[string]listed{}
		}
		t.known[name] = answer
	}
	if answer.err != nil {
		return Pin{}, answer.err
	}
	references := answer.references
	commit := references["refs/tags/"+tag]
	switch _, branch := references["refs/heads/"+tag]; {
	case branch:
		return Pin{}, fmt.Errorf("%s is a branch of %s, so it has no fixed version", tag, repository)
	case commit == "":
		return Pin{}, fmt.Errorf("%s has no tag %s", repository, tag)
	case !commitPattern.MatchString(commit):
		return Pin{}, errors.New("the tag does not point to a commit")
	}
	return Pin{commit, exact(references, tag, commit)}, nil
}

// SameOwner reports whether two repositories belong to the same account. Only
// then may a key for one of them ask about the other.
func SameOwner(repository, action string) bool {
	owner, _, _ := strings.Cut(repository, "/")
	other, _, _ := strings.Cut(action, "/")
	return strings.EqualFold(owner, other)
}

// exact returns the longest version of a commit that a tag stands for, so v4.2.2
// for v4. People and Dependabot can tell from it what is installed. The same tags
// always give the same answer, because the run and the publisher compare theirs.
func exact(references map[string]string, tag, commit string) string {
	best := tag
	for name, at := range references {
		other, isTag := strings.CutPrefix(name, "refs/tags/")
		if !isTag || at != commit || !strings.HasPrefix(other, tag+".") || !numbers.MatchString(other) {
			continue
		}
		longer, dots := strings.Count(other, "."), strings.Count(best, ".")
		newer := version.Compare(other, best)
		if longer > dots || longer == dots && (newer > 0 || newer == 0 && other > best) { // v1.2 and v1.02 are equal
			best = other
		}
	}
	return best
}
