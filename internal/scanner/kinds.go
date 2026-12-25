package scanner

import (
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/model"
)

// Kind is one kind of problem in a project's own files.
type Kind struct {
	// Name is what a person writes to look for it, and Problems what to call it.
	Name, Problems string
	// Check is its name in OwnFiles.
	Check   string
	setting func(*config.Scanners) *bool
}

// Kinds lists what a person can ask for without a configuration.
var Kinds = []Kind{
	{"secrets", "secrets", Gitleaks, func(s *config.Scanners) *bool { return &s.Gitleaks }},
	{"workflows", "unsafe workflows", Zizmor, func(s *config.Scanners) *bool { return &s.Zizmor }},
	{"infrastructure", "unsafe server settings", Trivy, func(s *config.Scanners) *bool { return &s.TrivyConfig }},
	{"code", "unsafe code", Opengrep, func(s *config.Scanners) *bool { return &s.Opengrep }},
}

// Names returns the names of all kinds, for a text.
func Names() string {
	var names []string
	for _, kind := range Kinds {
		names = append(names, kind.Name)
	}
	return strings.Join(names, ", ")
}

// Looking returns the settings that look for the kinds with these names.
func Looking(names []string) (config.Scanners, error) {
	var settings config.Scanners
	for _, name := range names {
		index := slices.IndexFunc(Kinds, func(kind Kind) bool { return kind.Name == name })
		if index < 0 {
			return settings, fmt.Errorf("there is no check for %q: use one or more of %s", name, Names())
		}
		*Kinds[index].setting(&settings) = true
	}
	return settings, nil
}

// maxRead bounds how much of a file is read to compare a line in it.
const maxRead = 64 << 20

// placed is a weakness with a checksum of the text of its lines, which is empty
// when nobody could read them. The text can be a secret, so even its checksum
// never leaves this file.
type placed struct {
	model.Weakness
	text string
}

// place reads each file once, and keeps no text: a file can have thousands of
// problems, also on one long line.
func place(dir string, found []model.Weakness) []placed {
	all, files := make([]placed, len(found)), map[string][]int{}
	for i, weakness := range found {
		all[i].Weakness = weakness
		files[weakness.File] = append(files[weakness.File], i)
	}
	for file, places := range files {
		lines := readLines(dir, file)
		for _, i := range places {
			first := max(all[i].Line, 1) - 1
			last := max(first, all[i].Line, all[i].End)
			text := strings.Join(lines[min(first, len(lines)):min(last, len(lines))], "")
			if text = strings.TrimSpace(text); text != "" {
				sum := sha256.Sum256([]byte(text))
				all[i].text = string(sum[:])
			}
		}
	}
	return all
}

func readLines(dir, name string) []string {
	file, err := os.OpenInRoot(dir, name) // a link must not lead out of the project
	if err != nil {
		return nil
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxRead))
	if err != nil {
		return nil // half a line could look like another one
	}
	return strings.SplitAfter(string(data), "\n")
}

// Without leaves out what an older version of the project has too, and returns
// how many these are. Both versions are folders. A secret is known when its text is
// in the older version, wherever that was: another one in its place is new. Other
// problems are known when the same file had as many of them.
func (w *Weaknesses) Without(dir string, older Weaknesses, before string) int {
	left, known := place(dir, w.Found), place(before, older.Found)
	sameText := func(a, b placed) bool { return a.text != "" && a.text == b.text }
	for _, same := range []func(a, b placed) bool{
		func(a, b placed) bool { return a.File == b.File && sameText(a, b) }, // first, so that the new one is left
		func(a, b placed) bool {
			if a.Tool == Gitleaks {
				return sameText(a, b)
			}
			return a.File == b.File
		},
	} {
		left = slices.DeleteFunc(left, func(a placed) bool {
			index := slices.IndexFunc(known, func(b placed) bool { return a.ID() == b.ID() && same(a, b) })
			if index >= 0 {
				known = slices.Delete(known, index, index+1)
			}
			return index >= 0
		})
	}
	all := len(w.Found)
	w.Found = nil
	for _, found := range left {
		w.Found = append(w.Found, found.Weakness)
	}
	return all - len(left)
}
