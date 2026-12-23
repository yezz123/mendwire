package triage

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"path/filepath"
	"slices"
)

// notice stands in the place of a closed file.
const notice = "Mendwire closed this file for you, because it seems to hold a password or a key.\n" +
	"Work without it, and leave it as it is. If your answer depends on it, say so.\n"

// closedFile is what a closed file really holds.
type closedFile struct {
	data []byte
	mode fs.FileMode
}

// closeFile puts a notice in the place of a file, so that no model can read it,
// whoever runs the model.
func (p *Project) closeFile(name string) error {
	name = path.Clean(filepath.ToSlash(name))
	if _, closed := p.closed[name]; closed {
		return nil // the notice is not what it really holds
	}
	info, err := p.root.Lstat(name)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil // an update removed it
	case err != nil:
		return err
	case !info.Mode().IsRegular():
		return errors.New("it is not a regular file")
	}
	data, err := p.root.ReadFile(name)
	if err != nil {
		return err
	}
	p.closed[name] = closedFile{data, info.Mode().Perm()}
	return p.root.WriteFile(name, []byte(notice), info.Mode().Perm())
}

// reopenFiles puts the closed files back as they were, whatever a model did to
// the notices.
func (p *Project) reopenFiles() error {
	var problems []error
	for _, name := range slices.Sorted(maps.Keys(p.closed)) {
		file := p.closed[name]
		if err := errors.Join(p.root.WriteFile(name, file.data, file.mode), p.root.Chmod(name, file.mode)); err != nil {
			problems = append(problems, fmt.Errorf("%s could not be put back: %w", name, err))
		}
	}
	return errors.Join(problems...)
}

// load returns what a file really holds, also when it is closed.
func (p *Project) load(name string) ([]byte, error) {
	if file, closed := p.closed[name]; closed {
		return file.data, nil
	}
	return p.root.ReadFile(name)
}
