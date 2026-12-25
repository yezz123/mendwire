// Package workflow repairs unsafe settings in the workflow files of GitHub
// Actions. It knows three repairs, and all of them only take something away from
// a workflow. The job that checks projects and the one that writes to GitHub both
// make a repair from the project's own file, so neither has to trust the other
// with the text of a workflow.
package workflow

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
)

// The rules of zizmor that have a repair.
const (
	Unpinned    = "unpinned-uses"         // an action whose code can change without notice
	Credentials = "artipacked"            // a checkout that leaves its key in the folder
	Permissions = "excessive-permissions" // a token that can do more than reading the code
)

// Rules lists them.
var Rules = []string{Unpinned, Credentials, Permissions}

// maxSize is far above the largest workflow that a person writes.
const maxSize = 512 << 10

// Problem is what zizmor found in one line of a workflow.
type Problem struct {
	Rule string `json:"rule"`
	Line int    `json:"line"`
}

// Repair is what was done about a problem.
type Repair struct {
	Problem
	// Action is the one that the repair is about, such as actions/checkout. For
	// permissions it is empty.
	Action string
	// Ref is the tag that named the action's version, and Pin what is there now.
	// Only an action that was pinned has them.
	Ref string
	Pin Pin
}

// Left is a problem that a person has to solve.
type Left struct {
	Problem
	Reason string
}

var filePattern = regexp.MustCompile(`^\.github/workflows/[^/\\\x00-\x1f\x7f]+\.ya?ml$`)

// IsFile reports whether GitHub runs a file as a workflow. It is false for
// everything else in .github, such as actions and the settings of Dependabot.
func IsFile(name string) bool { return filePattern.MatchString(name) && path.Clean(name) == name }

// Sum identifies the text of a workflow.
func Sum(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

// Read returns a workflow of the checkout in dir. A link could lead anywhere, so
// neither the file nor its folders may be one.
func Read(dir, name string) ([]byte, error) {
	if !IsFile(name) {
		return nil, fmt.Errorf("%q is not a workflow", name)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	for _, folder := range []string{".github", ".github/workflows"} {
		if info, err := root.Lstat(folder); err != nil {
			return nil, err
		} else if !info.IsDir() {
			return nil, fmt.Errorf("%s is not a folder", folder)
		}
	}
	switch info, err := root.Lstat(name); {
	case err != nil:
		return nil, err
	case !info.Mode().IsRegular():
		return nil, fmt.Errorf("%s is not a regular file", name)
	case info.Size() > maxSize:
		return nil, errTooLong
	}
	return root.ReadFile(name)
}

var errTooLong = errors.New("the file is too long for a workflow")

// Write replaces a workflow that Read returned.
func Write(dir, name string, content []byte) error {
	if _, err := Read(dir, name); err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	return root.WriteFile(name, content, fs.FileMode(0o644))
}

// CanRepair reports whether a rule has a repair. Whether it works for a certain
// workflow is another question.
func CanRepair(rule string) bool { return slices.Contains(Rules, rule) }
