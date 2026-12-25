package bundle

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"unicode"

	"github.com/yezz123/mendwire/internal/leak"
)

// Secrets says which revoked secrets the code can read from the environment.
type Secrets struct {
	Changes []SecretChange `json:"changes,omitempty"`
	// Left is for the summary of the run and for the issue.
	Left []leak.Left `json:"left,omitempty"`
}

// SecretChange names the strings of one file that hold a revoked secret. It has no
// part of the code. The publisher makes the change again, and the sum only tells
// whether both jobs mean the same.
type SecretChange struct {
	File   string       `json:"file"`
	Places []leak.Place `json:"places"`
	After  string       `json:"after"`
}

func (s Secrets) check() error {
	if len(s.Changes) > maxWorkflows || len(s.Left) > maxProblems {
		return errors.New("too many secrets change")
	}
	var problems []error
	seen := map[string]bool{}
	for _, change := range s.Changes {
		if seen[change.File] {
			problems = append(problems, fmt.Errorf("the file %q changes twice", change.File))
		}
		seen[change.File] = true
		problems = append(problems, change.check())
	}
	for _, left := range s.Left { // the issue shows them
		if !validFile(left.File) || !commitID.MatchString(left.Commit) || left.Line < 1 || len(left.Reason) > leak.MaxReason {
			problems = append(problems, fmt.Errorf("the reason about %q is wrong", left.File))
		}
	}
	return errors.Join(problems...)
}

func (c SecretChange) check() error {
	switch {
	case !validFile(c.File) || len(Protected([]string{c.File})) > 0:
		return fmt.Errorf("%q may not change", c.File)
	case !sumPattern.MatchString(c.After):
		return fmt.Errorf("the sum of %q is wrong", c.File)
	case len(c.Places) == 0 || len(c.Places) > maxProblems:
		return fmt.Errorf("%q has %d secrets", c.File, len(c.Places))
	}
	seen := map[leak.Place]bool{}
	for _, place := range c.Places {
		if seen[place] {
			return fmt.Errorf("%q changes twice in line %d", c.File, place.Line)
		}
		seen[place] = true
		if place.Line < 1 || place.Column < 1 {
			return fmt.Errorf("%q has no line %d with a column %d", c.File, place.Line, place.Column)
		}
	}
	return nil
}

func validFile(name string) bool {
	return fs.ValidPath(name) && name != "." && !strings.ContainsFunc(name, unicode.IsControl)
}
