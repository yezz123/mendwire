package fix

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"

	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/scan"
	"github.com/yezz123/mendwire/internal/version"
)

// maxFileSize is the same as for the scan.
const maxFileSize = 64 << 20

// request is the update of one file.
type request struct {
	root    string // the project on disk
	file    string // relative to root
	name    string
	changes []change
}

// change is a vulnerable version in a file, and the lowest one that fixes it.
// Each version has its own, because the fix of another one can be a new major
// version.
type change struct {
	model.Component
	to string
}

// newRequest asks for the changes that a scan still calls for.
func newRequest(dir string, plan Plan, file string, now scan.Result) request {
	wanted := request{root: dir, file: file, name: plan.Name}
	places := map[model.Component]int{}
	for _, finding := range stillThere(plan, now) {
		if finding.Component.Path != file || finding.FixedVersion == "" {
			continue
		}
		i, known := places[finding.Component]
		if !known {
			places[finding.Component] = len(wanted.changes)
			wanted.changes = append(wanted.changes, change{finding.Component, finding.FixedVersion})
		} else if version.Compare(finding.FixedVersion, wanted.changes[i].to) > 0 {
			wanted.changes[i].to = finding.FixedVersion
		}
	}
	return wanted
}

// fix returns what a version has to become, or "" when it can stay.
func (r request) fix(from string) string {
	for _, known := range r.changes {
		if known.Version == from {
			return known.to
		}
	}
	return ""
}

// highest returns the version that fixes all of them.
func highest(changes []change) string {
	return slices.MaxFunc(changes, func(a, b change) int { return version.Compare(a.to, b.to) }).to
}

// folder returns where the file is on disk.
func (r request) folder() string {
	return filepath.Join(r.root, filepath.FromSlash(path.Dir(r.file)))
}

// has reports whether another file exists next to this one.
func (r request) has(file string) bool {
	_, err := os.Stat(filepath.Join(r.folder(), file))
	return err == nil
}

// nearest returns the closest folder with a file, from this one upwards. It can
// be outside of the project, because package managers look there as well.
func (r request) nearest(file string) string {
	folder, err := filepath.Abs(r.folder())
	for err == nil {
		if _, err := os.Stat(filepath.Join(folder, file)); err == nil {
			return folder
		}
		above := filepath.Dir(folder)
		if above == folder {
			break
		}
		folder = above
	}
	return ""
}

// read returns a file from the folder of the request, like readFile.
func (r request) read(name string) []byte {
	return readFile(r.root, path.Join(path.Dir(r.file), name))
}

// readJSON decodes a file from the folder of the request. A file that is
// missing, too large or broken gives false.
func (r request) readJSON(name string, into any) bool {
	return json.Unmarshal(r.read(name), into) == nil
}

// keep notes what is in a file next to this one, and returns a function that puts
// it back. A file that is not there now is removed then.
func (r request) keep(name string) (restore func() error) {
	nothing := func() error { return nil }
	if name == "" {
		return nothing
	}
	root, err := os.OpenRoot(r.root)
	if err != nil {
		return nothing // no command can run there
	}
	file := path.Join(path.Dir(r.file), name)
	before, err := root.ReadFile(file)
	return func() error {
		defer root.Close()
		switch {
		case err == nil:
			return root.WriteFile(file, before, 0o644)
		case errors.Is(err, fs.ErrNotExist):
			return root.RemoveAll(file)
		}
		return nil // such as a link to a place outside of the project
	}
}

// readFile returns nothing for a file that is missing or too large, or that
// links to a place outside of the folder.
func readFile(folder, name string) []byte {
	file, err := os.OpenInRoot(folder, name)
	if err != nil {
		return nil
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxFileSize+1))
	if err != nil || len(data) > maxFileSize {
		return nil
	}
	return data
}
