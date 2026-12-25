package leak

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/gitx"
)

// Revoked is an entry of the configuration, with the line that it names. The line
// holds a secret, so it must not go anywhere.
type Revoked struct {
	config.Revoked
	line string
}

// Left is a revoked secret that a person has to take out of the code.
type Left struct {
	File   string `json:"file"`
	Line   int    `json:"line"`
	Commit string `json:"commit"`
	Reason string `json:"reason"`
}

// Another is the reason when a person has to revoke one more secret, and to name
// it in an entry of its own.
const Another = "this secret is no longer in the file, but another one is. Revoke that one too, and name its place in mendwire.yml"

// Leave says why nothing happens for some entries.
func Leave(entries []Revoked, reason string) []Left {
	var left []Left
	for _, entry := range entries {
		left = append(left, Left{entry.Path, entry.Line, entry.Commit, reason})
	}
	return left
}

// Load reads the lines that the configuration names, each in its own commit. Such
// a commit can hold other secrets too. So it gets a repository of its own, which is
// gone before any code of the project or an agent starts.
func Load(ctx context.Context, runner execx.Runner, url, token string, entries []config.Revoked) (known []Revoked, left []Left, err error) {
	dir, err := os.MkdirTemp("", "mendwire-revoked-")
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		if failed := os.RemoveAll(dir); failed != nil && err == nil {
			err = failed
		}
	}()
	repo, err := gitx.Empty(ctx, runner, dir)
	if err != nil {
		return nil, nil, err
	}
	for _, entry := range entries {
		content, err := repo.FileAt(ctx, url, token, entry.Commit, entry.Path, maxSize)
		read := Revoked{entry, strings.TrimSpace(Line(content, entry.Line))}
		switch {
		case err != nil:
			left = append(left, Leave([]Revoked{read}, err.Error())...)
		case read.line == "":
			left = append(left, Leave([]Revoked{read}, "there is nothing in this line of this commit")...)
		default:
			known = append(known, read)
		}
	}
	return known, left, nil
}

// Names returns the index of the entry about a text, or -1. The text has to be in
// the line that a person named. So a new secret in the same place is not covered.
func Names(known []Revoked, file, text string) int {
	return slices.IndexFunc(known, func(r Revoked) bool { return r.Path == file && text != "" && strings.Contains(r.line, text) })
}

// Changes names the variable for each place in a file. It fails when a string is not
// one that a person revoked, and when an entry would stand for two secrets.
func Changes(known []Revoked, file string, content []byte, places []Place) ([]Change, error) {
	var changes []Change
	texts := map[int]string{}
	for _, place := range places {
		text, err := Text(file, content, place)
		if err != nil {
			return nil, err
		}
		index := Names(known, file, text)
		if index < 0 {
			return nil, fmt.Errorf("line %d has another text than the one that mendwire.yml calls revoked", place.Line)
		}
		if earlier, seen := texts[index]; seen && earlier != text {
			return nil, ErrSeveral
		}
		texts[index] = text
		changes = append(changes, Change{place, known[index].Variable})
	}
	return changes, nil
}

// ErrSeveral says that one variable is not enough.
var ErrSeveral = errors.New("there are several secrets in this line, and one variable cannot hold them all")

// Is reports whether a line of the file as it is now is the one that a person
// named.
func (r Revoked) Is(line string) bool { return strings.TrimSpace(line) == r.line }
