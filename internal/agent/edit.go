package agent

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/redact"
	"github.com/yezz123/mendwire/internal/triage"
)

func (w *workspace) replace(name, old, replacement string) (string, error) {
	name, err := w.changeable(name)
	if err != nil {
		return "", err
	}
	data, err := w.load(name)
	if err != nil {
		return "", err
	}
	text, old := unixLines(data), unixLines(old) // read_file does not show how a line ends
	switch count := strings.Count(text, old); {
	case old == "":
		return "", errors.New("old is empty")
	case old == unixLines(replacement):
		return "", errors.New("old and new are the same")
	case count == 0:
		return "", fmt.Errorf("%s does not contain the old text; read the file and copy the text exactly", name)
	case count > 1:
		return "", fmt.Errorf("%s contains the old text %d times; add lines around it until it is unique", name, count)
	}
	start := strings.Index(text, old)
	before, after := data[:place(data, start)], data[place(data, start+len(old)):]
	return w.save(name, data, before+linesLike(data, replacement)+after)
}

func (w *workspace) write(name, content string) (string, error) {
	name, err := w.changeable(name)
	if err != nil {
		return "", err
	}
	before, err := w.load(name)
	if _, missing := w.root.Lstat(name); err != nil && !errors.Is(missing, fs.ErrNotExist) {
		return "", err // a model must not replace what it cannot read
	}
	if before != "" {
		content = linesLike(before, content)
	}
	if err := w.root.MkdirAll(path.Dir(name), 0o750); err != nil {
		return "", fmt.Errorf("the folder of %s cannot be created", name)
	}
	return w.save(name, before, content)
}

func (w *workspace) save(name, before, content string) (string, error) {
	switch {
	case len(content) > triage.MaxFile:
		return "", errors.New("the text is too long")
	case strings.Count(content, redact.Removed) > strings.Count(before, redact.Removed):
		return "", fmt.Errorf("%s stands for a key that you cannot see, and saving it would delete the key; use %s around it", redact.Removed, editTool)
	}
	if err := w.root.WriteFile(name, []byte(content), 0o600); err != nil {
		return "", fmt.Errorf("%s cannot be written", name)
	}
	return "saved " + name, nil
}

// changeable refuses files that would only get the whole change discarded.
func (w *workspace) changeable(name string) (string, error) {
	name, err := w.inside(name)
	if err != nil {
		return "", err
	}
	if len(bundle.Protected([]string{name})) > 0 {
		return "", fmt.Errorf("%s is protected; leave it as it is", name)
	}
	if triage.Lockfile(name) {
		return "", fmt.Errorf("%s is made by a program; change the file it is made from", name)
	}
	return name, nil
}

// unixLines ends every line of a text in \n.
func unixLines(text string) string { return strings.ReplaceAll(text, "\r\n", "\n") }

// linesLike ends the lines of a text in the same way as most lines of a file.
func linesLike(file, text string) string {
	text = unixLines(text)
	if windows := strings.Count(file, "\r\n"); 2*windows > strings.Count(file, "\n") {
		text = strings.ReplaceAll(text, "\n", "\r\n")
	}
	return text
}

// place returns where the byte n of unixLines(data) is in data.
func place(data string, n int) int {
	at := 0
	for range n {
		if strings.HasPrefix(data[at:], "\r\n") {
			at++
		}
		at++
	}
	return at
}
