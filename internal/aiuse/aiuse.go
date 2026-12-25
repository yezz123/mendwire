// Package aiuse lists what a project uses AI for: the providers and models that
// its code asks, the libraries for that, the agents that work on it, and the
// servers that give them tools. It only lists, and judges nothing.
//
// The files belong to strangers. So a name in the list is one of ours, or has a
// form that no secret has, and no other text of a file gets into the list.
package aiuse

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/glob"
	"github.com/yezz123/mendwire/internal/inventory"
	"github.com/yezz123/mendwire/internal/model"
)

// Kind says what something in the list is.
type Kind string

// The kinds, in the order of the list.
const (
	Provider Kind = "provider"
	Model    Kind = "model"
	Library  Kind = "library"
	Agent    Kind = "agent"
	Server   Kind = "tool server"
)

var kinds = []Kind{Provider, Model, Library, Agent, Server}

const (
	maxFile  = 2 << 20 // a larger one was hardly written by a person
	maxUses  = 1000
	maxNamed = 5 // files in a notice
)

// Use is one thing that a project uses.
type Use struct {
	Kind Kind   `json:"kind"`
	Name string `json:"name"`
	// Detail says what starts a tool server, or on which computer it is.
	Detail string `json:"detail,omitempty"`
	// AnyVersion is true for a tool server that is downloaded at each start,
	// without a fixed version.
	AnyVersion bool `json:"any_version,omitempty"`
	// Places has the first line in each file.
	Places []Place `json:"places"`
}

// Place is where a project uses something. Line is 0 when it is about the whole
// file.
type Place struct {
	File string `json:"file"`
	Line int    `json:"line,omitempty"`
}

// List is what a project uses.
type List struct {
	Uses []Use `json:"uses"`
	// Read counts the files that were searched.
	Read int `json:"files_read"`
	// Notices and Problems say what was not searched.
	Notices  []model.Notice `json:"-"`
	Problems []string       `json:"-"`
}

// Find searches the files of the project in dir, without those that match one of
// the patterns in exclude.
func Find(dir string, exclude []string) (List, error) {
	root, err := os.OpenRoot(dir) // keeps links from leading outside dir
	if err != nil {
		return List{}, fmt.Errorf("open project: %w", err)
	}
	defer root.Close()
	found := search{root: root, exclude: exclude, index: map[string]int{}}
	if err := fs.WalkDir(root.FS(), ".", found.visit); err != nil {
		return List{}, fmt.Errorf("walk project: %w", err)
	}
	return found.finish(), nil
}

type search struct {
	List
	root    *os.Root
	exclude []string
	index   map[string]int // where each use is in Uses
	large   []string
	links   []string
	left    int // uses that are over the limit
}

func (s *search) visit(name string, entry fs.DirEntry, err error) error {
	folder := entry != nil && entry.IsDir()
	skip := func() error {
		if folder {
			return fs.SkipDir
		}
		return nil
	}
	switch {
	case err != nil:
		s.problem(name, err)
		return skip()
	case name == ".":
		return nil
	case glob.MatchAny(s.exclude, name), folder && inventory.Installed(s.root.FS(), name):
		return skip()
	}
	agent := agentOf(name, folder)
	if agent != "" {
		s.add(Use{Kind: Agent, Name: agent}, Place{File: name})
	}
	servers := serversIn(name)
	switch {
	case folder || servers == nil && !searched(name):
	case !entry.Type().IsRegular():
		s.links = append(s.links, name)
	default:
		s.file(name, servers)
	}
	return nil
}

// file searches one file. Servers reads the tool servers in it, or is nil.
func (s *search) file(name string, servers reader) {
	data, err := s.read(name)
	if errors.Is(err, errLarge) && servers == nil {
		s.large = append(s.large, name)
		return
	}
	if err == nil && servers != nil {
		var all []server
		if all, err = servers(data); err == nil {
			for _, one := range all {
				s.add(one.use(), Place{name, one.line})
			}
		}
	}
	if err != nil {
		s.problem(name, err)
		return
	}
	s.Read++
	for _, hit := range hits(name, data) {
		s.add(hit.use, Place{name, 1 + bytes.Count(data[:hit.at], []byte{'\n'})})
	}
}

var errLarge = fmt.Errorf("larger than %d MB, the limit for such a file", maxFile>>20)

func (s *search) read(name string) ([]byte, error) {
	file, err := s.root.Open(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxFile+1))
	if err == nil && len(data) > maxFile {
		err = errLarge
	}
	return bytes.TrimPrefix(data, []byte("\ufeff")), err
}

// problem says why a file was not read. The error of a parser could quote it.
func (s *search) problem(name string, err error) {
	reason := "it could not be read as " + strings.ToUpper(strings.TrimPrefix(path.Ext(name), "."))
	if broken, ok := errors.AsType[*fs.PathError](err); ok {
		reason = broken.Err.Error()
	} else if errors.Is(err, errLarge) {
		reason = err.Error()
	}
	s.Problems = append(s.Problems, name+": "+reason)
}

// add keeps the first place in each file.
func (s *search) add(use Use, place Place) {
	key := strings.Join([]string{string(use.Kind), use.Name, use.Detail}, "\n") // the detail also says that there is no version
	i, known := s.index[key]
	if !known {
		if len(s.Uses) == maxUses {
			s.left++
			return
		}
		i = len(s.Uses)
		s.index[key], s.Uses = i, append(s.Uses, use)
	}
	places := &s.Uses[i].Places
	if last := len(*places) - 1; last >= 0 && (*places)[last].File == place.File {
		if first := &(*places)[last].Line; place.Line > 0 && (*first == 0 || place.Line < *first) {
			*first = place.Line
		}
		return
	}
	*places = append(*places, place)
}

func (s *search) finish() List {
	slices.SortFunc(s.Uses, func(a, b Use) int {
		return cmp.Or(
			cmp.Compare(slices.Index(kinds, a.Kind), slices.Index(kinds, b.Kind)),
			cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Detail, b.Detail),
		)
	})
	s.notice("Files were too large to search them for AI", s.large)
	s.notice("Links were not followed to search them for AI", s.links)
	if s.left > 0 {
		s.Notices = append(s.Notices, model.Notice{
			Title: "The list of what uses AI is not complete", Detail: fmt.Sprintf("It ends after %d entries.", maxUses),
		})
	}
	return s.List
}

func (s *search) notice(title string, files []string) {
	if len(files) == 0 {
		return
	}
	text := strings.Join(files[:min(len(files), maxNamed)], ", ")
	if more := len(files) - maxNamed; more > 0 {
		text += fmt.Sprintf(" and %d more", more)
	}
	s.Notices = append(s.Notices, model.Notice{Title: title, Detail: text})
}
