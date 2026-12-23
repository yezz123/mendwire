package agent

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
)

// notice stands in the place of a closed file.
const notice = "Mendwire closed this file for you, because it seems to hold a password or a key.\n" +
	"Work without it, and leave it as it is. If your answer depends on it, say so.\n"

// closeFiles puts a notice in the place of files that hold secrets, so that no
// model can read them, whoever runs it. The function it returns puts the files
// back as they were, whatever the model did to the notice.
func closeFiles(dir string, names []string) (reopen func() error, err error) {
	if len(names) == 0 {
		return func() error { return nil }, nil
	}
	root, err := os.OpenRoot(dir) // no link leads out of it
	if err != nil {
		return nil, err
	}
	type original struct {
		name string
		data []byte
		mode fs.FileMode
	}
	var closed []original
	reopen = func() error {
		var problems []error
		for _, file := range closed {
			if err := errors.Join(root.WriteFile(file.name, file.data, file.mode), root.Chmod(file.name, file.mode)); err != nil {
				problems = append(problems, fmt.Errorf("%s could not be put back: %w", file.name, err))
			}
		}
		closed = nil
		return errors.Join(append(problems, root.Close())...)
	}
	for _, name := range names {
		err := func() error {
			info, err := root.Lstat(name)
			if errors.Is(err, fs.ErrNotExist) {
				return nil // the update removed it
			}
			if err != nil {
				return err
			}
			if !info.Mode().IsRegular() {
				return errors.New("it is not a regular file")
			}
			data, err := root.ReadFile(name)
			if err != nil {
				return err
			}
			closed = append(closed, original{name, data, info.Mode().Perm()})
			return root.WriteFile(name, []byte(notice), info.Mode().Perm())
		}()
		if err != nil {
			return nil, errors.Join(fmt.Errorf("%s holds a secret and could not be closed: %w", name, err), reopen())
		}
	}
	return reopen, nil
}
