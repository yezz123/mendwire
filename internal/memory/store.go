package memory

import (
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	// version changes when an older Mendwire could not read the file. It is also in
	// the file's name, so that two versions never replace each other's. A new kind of
	// fact does not change it: an older Mendwire leaves out what it does not know, and
	// drops it from the file when it saves a fact of its own.
	version = 1
	maxFile = 4 << 20 // bytes, more than the most facts need
)

// file is what the memory of one repository looks like on disk.
type file struct {
	Version    int    `json:"version"`
	Repository string `json:"repository"`
	// Decided says that the decisions are all there are, because somebody asked GitHub.
	Decided bool   `json:"decided,omitempty"`
	Facts   []Fact `json:"facts"`
}

// using lets one team of this process read or write at a time. Several work on
// one repository side by side, and two that finish together must both keep their
// facts. It does not reach other processes: when two of them save the facts of
// one repository within the same few milliseconds, one loses what it learned.
var using sync.Mutex

// errUnusable marks a file that was read and holds no memory of the repository.
// A file that could not be read may still hold one.
var errUnusable = errors.New("the memory file is of no use")

// Load returns the facts about a repository that are not too old, the oldest
// first. The folder can come from a cache, so nothing in it is taken on trust.
// The error says why a file is there and cannot be used. Then nothing is known.
func Load(folder, repository string, now time.Time) ([]Fact, error) {
	facts, _, err := Review(folder, repository, now)
	return facts, err
}

// Review is Load, and also says how many facts it left out.
func Review(folder, repository string, now time.Time) (facts []Fact, left int, err error) {
	using.Lock() // Windows cannot open a file while another one takes its place
	defer using.Unlock()
	return load(folder, repository, now)
}

func load(folder, repository string, now time.Time) (facts []Fact, left int, err error) {
	saved, err := open(folder, repository)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	facts = usable(saved.Facts, repository, now)
	return facts, len(saved.Facts) - len(facts), nil
}

// open reads the file of a repository, and makes sure that it is one.
func open(folder, repository string) (file, error) {
	saved, err := read(path(folder, repository))
	switch {
	case err != nil:
		return file{}, err
	case saved.Version != version:
		return file{}, fmt.Errorf("%w: it has the version %d, and not %d", errUnusable, saved.Version, version)
	case key(saved.Repository) != key(repository):
		return file{}, fmt.Errorf("%w: it is about another repository", errUnusable)
	}
	return saved, nil
}

// usable returns the facts in the right form that can be about the repository and are
// not too old, the oldest first, and no more than the memory keeps.
func usable(facts []Fact, repository string, now time.Time) []Fact {
	var good []Fact
	for _, fact := range facts {
		if fact, err := fact.Clean(); err == nil && fact.fits(repository) && fact.lives(now) {
			good = append(good, fact)
		}
	}
	return newest(good)
}

func read(name string) (file, error) {
	var saved file
	info, err := os.Lstat(name) // a link could lead anywhere
	switch {
	case err != nil:
		return saved, err
	case !info.Mode().IsRegular():
		return saved, errors.New("the memory file is not a file")
	case info.Size() > maxFile:
		return saved, fmt.Errorf("%w: it is too large", errUnusable)
	}
	data, err := os.ReadFile(name)
	if err != nil {
		return saved, err
	}
	if err := json.Unmarshal(data, &saved); err != nil {
		// It can repeat a number, and one in this file can be as long as the file.
		return saved, fmt.Errorf("%w: it is broken: %.200s", errUnusable, err.Error())
	}
	return saved, nil
}

// Save adds facts that were learned today to those of a repository.
func Save(folder, repository string, learned []Fact, now time.Time) error {
	learned = slices.Clone(learned)
	for i := range learned {
		learned[i].Learned = now.UTC().Format(time.DateOnly)
	}
	return change(folder, repository, now, func(saved *file) {
		for _, fact := range learned {
			saved.Facts = Add(saved.Facts, fact)
		}
	})
}

// change reads the file again, because another team may have saved in the meantime.
// It replaces a file of no use, but leaves one alone that it cannot read.
func change(folder, repository string, now time.Time, work func(*file)) error {
	using.Lock()
	defer using.Unlock()
	saved, err := open(folder, repository)
	if err != nil && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, errUnusable) {
		return err
	}
	saved.Version, saved.Repository = version, repository
	saved.Facts = usable(saved.Facts, repository, now)
	work(&saved)
	saved.Facts = newest(saved.Facts)
	return write(path(folder, repository), saved)
}

// write replaces the file in one step, so that nobody reads half of it.
func write(name string, content file) (err error) {
	data, err := json.MarshalIndent(content, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
		return err
	}
	beside, err := os.CreateTemp(filepath.Dir(name), ".new-*") // only its owner can read it
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, os.Remove(beside.Name()))
		}
	}()
	_, err = beside.Write(append(data, '\n'))
	if err = errors.Join(err, beside.Close()); err != nil {
		return err
	}
	return os.Rename(beside.Name(), name)
}

// newest sorts the facts, the oldest first, and leaves out the oldest when there are
// too many. Decisions have room of their own, or a run with many facts would push
// them out.
func newest(facts []Fact) []Fact {
	slices.SortStableFunc(facts, func(a, b Fact) int { return cmp.Compare(a.Learned, b.Learned) })
	decisions := len(facts) - len(slices.DeleteFunc(slices.Clone(facts), isDecision))
	over := map[bool]int{true: decisions - MaxDecisions, false: len(facts) - decisions - MaxFacts}
	return slices.DeleteFunc(facts, func(fact Fact) bool {
		over[isDecision(fact)]--
		return over[isDecision(fact)] >= 0
	})
}

// path returns the file for a repository. Its name is made of the repository's
// name, but no name from outside becomes a path.
func path(folder, repository string) string {
	sum := sha256.Sum256([]byte(key(repository)))
	return filepath.Join(folder, fmt.Sprintf("v%d-%x.json", version, sum))
}

// key is the same for all ways to write the name of one repository. GitHub does
// not tell upper from lower case, but the folder of a project without a name can
// lie beside one that differs only in that.
func key(repository string) string {
	if filepath.IsAbs(repository) {
		return repository
	}
	return strings.ToLower(repository)
}
