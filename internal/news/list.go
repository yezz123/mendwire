// Package news compares what the projects used at the last run with what the
// sources say now. It needs no model, and no code of a project.
package news

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/model"
)

// maxFile is more than the packages of a thousand large projects need.
const maxFile = 256 << 20

// List says what is known about each repository. There are two of them. A run
// writes the first one, with the packages that it found. The second one has the
// news that was told since then, so that nobody hears of it twice. They are two
// files, because a run can take hours, and would undo what was told meanwhile.
//
// The code of a project runs in the same job as the run, and could change its
// list. So nothing in it is trusted: a name in it only counts when it is in the
// configuration.
type List struct {
	Repositories map[string]Entry `json:"repositories"`
}

// Entry is what is known about one repository.
type Entry struct {
	// Commit is the last one that was looked at, and At says when.
	Commit     string            `json:"commit,omitempty"`
	At         time.Time         `json:"at,omitzero"`
	Components []model.Component `json:"components,omitempty"`
	Known      []Known           `json:"known,omitempty"`
}

// Known is a vulnerability in a package that a run has seen, or that was told.
type Known struct {
	Ecosystem string         `json:"ecosystem"`
	Name      string         `json:"name"`
	IDs       []string       `json:"ids"`
	Severity  model.Severity `json:"severity"`
	Attacked  bool           `json:"attacked,omitempty"` // it is in CISA's list
	Briefed   bool           `json:"briefed,omitempty"`  // Zero Wire writes about it
}

func knownFrom(finding model.Finding) Known {
	return Known{
		Ecosystem: finding.Component.Ecosystem, Name: finding.Component.Name, IDs: finding.Advisory.IDs(),
		Severity: finding.Advisory.Severity, Attacked: finding.Advisory.Exploited != nil, Briefed: finding.Advisory.Briefing != "",
	}
}

// same reports whether both are about one vulnerability in one package. Two
// sources can name it differently, and a new version of the package can have it too.
func (k Known) same(other Known) bool {
	return k.Ecosystem == other.Ecosystem && k.Name == other.Name &&
		slices.ContainsFunc(k.IDs, func(id string) bool { return slices.Contains(other.IDs, id) })
}

// Load reads a list. It is empty when there is no such file. A damaged one is an
// error, because an empty list would make everything news.
func Load(path string) (List, error) {
	list := List{Repositories: map[string]Entry{}}
	file, err := os.Open(path)
	if os.IsNotExist(err) {
		return list, nil
	}
	if err != nil {
		return list, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxFile+1))
	if err != nil {
		return list, err
	}
	if len(data) > maxFile {
		return list, fmt.Errorf("%s is larger than %d MB", path, maxFile>>20)
	}
	if err := json.Unmarshal(data, &list); err != nil {
		return List{Repositories: map[string]Entry{}}, fmt.Errorf("%s is damaged, so delete it: %w", path, err)
	}
	if list.Repositories == nil {
		list.Repositories = map[string]Entry{}
	}
	return list, nil
}

// Save writes the list in one step, because the program can be stopped at any
// moment.
func (l List) Save(path string) error {
	data, err := json.Marshal(l)
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.new")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(file.Name()) }() // it is gone already when everything went well
	_, err = file.Write(data)
	if closed := file.Close(); err == nil {
		err = closed
	}
	if err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}

// key is how a list names a repository. GitHub does not care about its case.
func key(repository string) string { return strings.ToLower(repository) }

// Update takes over what a run found, and forgets the repositories that nobody
// looks after any more. What a run could not read stays as it was.
func (l List) Update(found []bundle.Repository, configured []config.Repository) {
	for _, repository := range found {
		if repository.Scan.ScannedAt.IsZero() {
			continue
		}
		entry := Entry{Commit: repository.Commit, At: repository.Scan.ScannedAt}
		for _, component := range repository.Scan.Found {
			component.Line = 0 // it only makes the file larger
			if last := len(entry.Components) - 1; last < 0 || entry.Components[last] != component {
				entry.Components = append(entry.Components, component)
			}
		}
		for _, finding := range repository.Scan.Findings {
			if known := knownFrom(finding); !slices.ContainsFunc(entry.Known, func(k Known) bool { return k.covers(known) }) {
				entry.Known = append(entry.Known, known)
			}
		}
		l.Repositories[key(repository.Name)] = entry
	}
	l.keep(configured)
}

// keep forgets every repository that is not configured.
func (l List) keep(configured []config.Repository) {
	for name := range l.Repositories {
		if !slices.ContainsFunc(configured, func(r config.Repository) bool { return key(r.Name) == name }) {
			delete(l.Repositories, name)
		}
	}
}

// covers reports whether nothing about the other one is new.
func (k Known) covers(other Known) bool {
	return k.same(other) && k.Severity == other.Severity && k.Attacked == other.Attacked && k.Briefed == other.Briefed
}
