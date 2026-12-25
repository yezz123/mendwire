// Package leak takes leaked secrets out of code. It puts a variable of the
// environment in the place of a string, by fixed rules. The job that checks
// projects and the one that writes to GitHub both make the change from the
// project's own file, so nothing between them holds a secret. No error of this
// package quotes the code.
package leak

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/yezz123/mendwire/internal/config"
)

// maxSize is far above the longest code that a person writes.
const maxSize = 1 << 20

// Place is a string in a file. It names no secret.
type Place struct {
	Line int `json:"line"`
	// Column is where the string starts, with its quote. It counts bytes, from 1.
	Column int `json:"column"`
}

// Change puts a variable in the place of a string.
type Change struct {
	Place
	Variable string
	// Entry is what a person said about the secret. Others says that the line they
	// named has more than one text, and this could be the wrong one.
	Entry  config.Revoked
	Others bool
}

// Expression returns how the code in a file reads a variable. It is empty for a
// file that Mendwire does not change.
func Expression(file, variable string) string {
	language := languageOf(file)
	if language == nil {
		return ""
	}
	return fmt.Sprintf(language.reads, variable)
}

// Stops reports whether the code in a file fails at once when a variable is
// missing.
func Stops(file string) bool {
	language := languageOf(file)
	return language != nil && language.stops
}

// InBrowsers reports whether the code in a file could be for a browser, which has
// no such variables.
func InBrowsers(file string) bool { return languageOf(file) == javaScript }

func languageOf(file string) *language { return languages[strings.ToLower(path.Ext(file))] }

// literal is a string in the code.
type literal struct {
	start, end int
	// reason says why a variable cannot take its place.
	reason string
}

// literals returns the strings of a file, in their order.
func literals(file string, content []byte) ([]literal, error) {
	language := languageOf(file)
	switch {
	case language == nil:
		return nil, errors.New("Mendwire can only do this in JavaScript, TypeScript, Python, Go, Java and Ruby") //nolint:staticcheck // a name
	case len(content) > maxSize:
		return nil, errors.New("the file is too long")
	case !utf8.Valid(content) || bytes.IndexByte(content, 0) >= 0:
		return nil, errors.New("the file is not plain UTF-8")
	case language == golang:
		return goLiterals(content)
	}
	return language.literals(content)
}

// Find returns the string of a line that a scanner means by two columns. They may
// be off by one, and hold more than the string.
func Find(file string, content []byte, line, from, to int) (Place, error) {
	all, err := literals(file, content)
	if err != nil {
		return Place{}, err
	}
	start, end := bounds(content, line)
	var found []literal
	for _, l := range all {
		inside := l.start >= start && l.end <= end
		if inside && l.start+1 < start+to && start+from-1 < l.end-1 {
			found = append(found, l)
		}
	}
	// Of a template and a string in its code, only the inner one counts.
	found = slices.DeleteFunc(found, func(outer literal) bool {
		return slices.ContainsFunc(all, func(l literal) bool {
			return l.start > outer.start && l.end < outer.end && l.start+1 <= start+from && l.end >= start+to-1
		})
	})
	switch {
	case len(found) == 0:
		return Place{}, errors.New("the secret is not in a string of its own")
	case len(found) > 1:
		return Place{}, errors.New("there are several strings, and it is not clear which one is the secret")
	case found[0].reason != "":
		return Place{}, errors.New(found[0].reason)
	}
	return Place{Line: line, Column: found[0].start - start + 1}, nil
}

// Text returns what is between the quotes. It is a secret, so it must not go
// anywhere.
func Text(file string, content []byte, place Place) (string, error) {
	all, err := literals(file, content)
	if err != nil {
		return "", err
	}
	return textAt(all, content, place)
}

func textAt(all []literal, content []byte, place Place) (string, error) {
	found, err := at(all, content, place)
	if err != nil {
		return "", err
	}
	return string(content[found.start+1 : found.end-1]), nil
}

func at(all []literal, content []byte, place Place) (literal, error) {
	start, end := bounds(content, place.Line)
	index := slices.IndexFunc(all, func(l literal) bool { return l.start == start+place.Column-1 && l.end <= end })
	switch {
	case index < 0:
		return literal{}, fmt.Errorf("there is no string in column %d of line %d", place.Column, place.Line)
	case all[index].reason != "":
		return literal{}, errors.New(all[index].reason)
	}
	return all[index], nil
}

// Replace puts variables in the place of strings, and adds an import if the
// language needs one. It fails when one of the texts is still in the file.
func Replace(file string, content []byte, changes []Change) ([]byte, error) {
	changes = slices.Clone(changes)
	slices.SortFunc(changes, func(a, b Change) int { // from the end, so that the places before stay right
		if a.Line != b.Line {
			return b.Line - a.Line
		}
		return b.Column - a.Column
	})
	reads, err := reader(file, content)
	if err != nil {
		return nil, err
	}
	all, err := literals(file, content)
	if err != nil {
		return nil, err
	}
	changed := slices.Clone(content)
	var secrets [][]byte
	for i, change := range changes {
		if i > 0 && changes[i-1].Place == change.Place {
			return nil, errors.New("a string changes twice")
		}
		found, err := at(all, content, change.Place)
		if err != nil {
			return nil, err
		}
		secrets = append(secrets, content[found.start+1:found.end-1])
		changed = slices.Replace(changed, found.start, found.end, []byte(fmt.Sprintf(reads, change.Variable))...)
	}
	for _, secret := range secrets {
		if bytes.Contains(changed, secret) {
			return nil, errors.New("the same text is in the file again, in a place that Mendwire cannot change")
		}
	}
	switch languageOf(file) {
	case golang:
		return goImport(content, changed)
	case python:
		return pythonImport(changed)
	default:
		return changed, nil
	}
}

// Line returns a line by its number, which starts at 1, or "".
func Line(content []byte, number int) string {
	start, end := bounds(content, number)
	return string(content[start:end])
}

// bounds returns where a line starts and ends, without what ends it.
func bounds(content []byte, number int) (start, end int) {
	for ; number > 1; number-- {
		next := bytes.IndexByte(content[start:], '\n')
		if next < 0 {
			return len(content), len(content)
		}
		start += next + 1
	}
	if number < 1 {
		return 0, 0
	}
	end = len(content)
	if next := bytes.IndexByte(content[start:], '\n'); next >= 0 {
		end = start + next
	}
	if end > start && content[end-1] == '\r' {
		end--
	}
	return start, end
}

// Sum identifies the text of a file that no longer holds a secret. That of the
// file before would let others guess a short password.
func Sum(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

// Read returns a file of the checkout in dir. A link could lead anywhere, so the
// file may not be one.
func Read(dir, name string) ([]byte, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	switch info, err := root.Lstat(name); {
	case err != nil:
		return nil, err
	case !info.Mode().IsRegular():
		return nil, errors.New("it is not a regular file")
	case info.Size() > maxSize:
		return nil, errors.New("the file is too long")
	}
	return root.ReadFile(name)
}

// Write replaces a file that Read returned.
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
