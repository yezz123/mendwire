package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/glob"
	"github.com/yezz123/mendwire/internal/inventory"
	"github.com/yezz123/mendwire/internal/llm"
	"github.com/yezz123/mendwire/internal/redact"
	"github.com/yezz123/mendwire/internal/triage"
)

const (
	maxFiles   = 300    // names in one list
	maxMatches = 100    // lines in one search
	maxLines   = 400    // of a file at once
	maxLine    = 400    // characters of a line; the rest is hardly code
	maxOutput  = 30_000 // characters of one answer
)

// workspace is everything a model can do with a checkout. Links cannot lead it
// out of there, and what it sees has no known kinds of keys in it.
type workspace struct {
	root *os.Root
	edit bool
}

const (
	listTool   = "list_files"
	searchTool = "search_files"
	readTool   = "read_file"
	editTool   = "edit_file"
	writeTool  = "write_file"
)

// failed starts every output that says what went wrong.
const failed = "error: "

func (w *workspace) tools() []llm.Tool {
	tools := []llm.Tool{
		{Name: listTool, Description: "List the project's files. Installed packages, such as node_modules, and built files are left out.", Parameters: json.RawMessage(
			`{"type":"object","properties":{"files":{"type":"string","description":"Which files, for example \"src/**\" or \"*.py\". Without it: all."}}}`)},
		{Name: searchTool, Description: "Find lines in the project's files. Upper and lower case count as the same. Lockfiles are only searched when files names them.", Parameters: json.RawMessage(
			`{"type":"object","required":["text"],"properties":{"text":{"type":"string","description":"A text or a regular expression."},"files":{"type":"string","description":"Which files, for example \"src/**\" or \"*.py\". Without it: all."}}}`)},
		{Name: readTool, Description: fmt.Sprintf("Read a file, at most %d lines at once. Each line starts with its number and a tab, which are not part of the file.", maxLines), Parameters: json.RawMessage(
			`{"type":"object","required":["path"],"properties":{"path":{"type":"string"},"from":{"type":"integer","description":"The first line to read. Without it: 1."},"to":{"type":"integer","description":"The last line to read. Name it when you need only a part of the file."}}}`)},
	}
	if w.edit {
		tools = append(
			tools,
			llm.Tool{Name: editTool, Description: "Replace a text in a file. The old text must be in the file exactly once, with the same spaces and line breaks, and without line numbers.", Parameters: json.RawMessage(
				`{"type":"object","required":["path","old","new"],"properties":{"path":{"type":"string"},"old":{"type":"string"},"new":{"type":"string"}}}`)},
			llm.Tool{Name: writeTool, Description: "Create a file, or replace all of it. Prefer edit_file for a file that exists.", Parameters: json.RawMessage(
				`{"type":"object","required":["path","content"],"properties":{"path":{"type":"string"},"content":{"type":"string"}}}`)},
		)
	}
	return tools
}

// do carries out a call and returns what the model sees. A mistake of the model
// is an answer too, so that it can do better.
func (w *workspace) do(call llm.Call) string {
	var input struct {
		Files, Text, Path, Old, New, Content string
		From, To                             int
	}
	if err := json.Unmarshal([]byte(call.Arguments), &input); err != nil {
		return failed + "the arguments are not the expected JSON: " + err.Error()
	}
	var output string
	var err error
	switch {
	case call.Name == listTool:
		output, err = w.list(input.Files)
	case call.Name == searchTool:
		output, err = w.search(input.Text, input.Files)
	case call.Name == readTool:
		output, err = w.read(input.Path, input.From, input.To)
	case call.Name == editTool && w.edit:
		output, err = w.replace(input.Path, input.Old, input.New)
	case call.Name == writeTool && w.edit:
		output, err = w.write(input.Path, input.Content)
	default:
		err = fmt.Errorf("there is no tool %q", call.Name)
	}
	if err != nil {
		return failed + err.Error()
	}
	return output
}

// each calls visit for every file that the pattern in files matches. When there
// is none, or visit could not use any, it says why: a model would take an empty
// result for an answer.
func (w *workspace) each(files string, visit func(name string) error) error {
	pattern := path.Clean(strings.TrimSpace(files))
	switch {
	case pattern == "." || pattern == "/":
		pattern = "**"
	case !strings.Contains(pattern, "/"):
		pattern = "**/" + pattern // "*.py" means all of them
	}
	pattern = strings.TrimPrefix(pattern, "/") // "/src" starts at the project's top folder
	used := false
	problem := fmt.Errorf("no file matches %q; a pattern only knows *, ** and ?, and installed packages, built files and files that may hold keys are left out", files)
	err := fs.WalkDir(w.root.FS(), ".", func(name string, entry fs.DirEntry, err error) error {
		switch {
		case errors.Is(err, fs.ErrPermission) && name != ".":
			return fs.SkipDir // such as the files of a database, which are no code
		case err != nil:
			return err
		case entry.IsDir() && inventory.Installed(w.root.FS(), name):
			return fs.SkipDir
		case !entry.Type().IsRegular() || hidden(name) || !glob.Match(pattern, name):
			return nil
		}
		if err := visit(name); err != nil {
			problem = err
		} else {
			used = true
		}
		return nil
	})
	if err != nil || used || pattern == "**" {
		return err
	}
	return problem
}

func (w *workspace) list(pattern string) (string, error) {
	var out strings.Builder
	found, shown := 0, 0
	err := w.each(pattern, func(name string) error {
		if found++; found <= maxFiles && out.Len() < maxOutput {
			fmt.Fprintln(&out, name)
			shown++
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	if found == 0 {
		return "no files", nil
	}
	if shown < found {
		fmt.Fprintf(&out, "[%d of %d files; ask for fewer with files]", shown, found)
	}
	return strings.TrimSuffix(out.String(), "\n"), nil
}

// matcher finds the lines that contain a text, or match it as an expression. Code
// can look like either: "items[0]" is an expression that does not match itself,
// and "yaml.load(" is none. One that matches even an empty line, such as
// "(a || b)", is useless.
func matcher(text string) (lines *regexp.Regexp, useless bool) {
	literal := "(?i)" + regexp.QuoteMeta(text)
	lines, err := regexp.Compile(literal + "|" + text)
	if err == nil && !lines.MatchString("") {
		return lines, false
	}
	return regexp.MustCompile(literal), err == nil
}

func (w *workspace) search(text, pattern string) (string, error) {
	text = strings.Trim(text, "\r\n")
	switch {
	case strings.TrimSpace(text) == "":
		return "", errors.New("text is empty")
	case strings.Contains(text, "\n"):
		return "", errors.New("text has several lines; search for one of them")
	}
	expression, useless := matcher(text)
	var out strings.Builder
	found, files := 0, 0
	err := w.each(pattern, func(name string) error {
		if triage.Lockfile(name) && !strings.Contains(pattern, path.Base(name)) {
			return fmt.Errorf("%s is only searched under its full name", name)
		}
		data, err := w.load(name)
		if err != nil {
			return err
		}
		before := found
		for i, line := range strings.Split(redact.Text(data), "\n") {
			if !expression.MatchString(line) {
				continue
			}
			if found++; found <= maxMatches && out.Len() < maxOutput {
				fmt.Fprintf(&out, "%s:%d: %s\n", name, i+1, cut(strings.TrimSpace(line)))
			}
		}
		if found > before {
			files++
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	switch {
	case found == 0 && useless:
		return "", fmt.Errorf("no line contains %q, and as an expression it matches even an empty line; search for something more specific", text)
	case found == 0:
		return "nothing found", nil
	}
	if shown := strings.Count(out.String(), "\n"); shown < found {
		fmt.Fprintf(&out, "[%d of %d lines in %d files; search for something more specific, or in fewer files]", shown, found, files)
	}
	return strings.TrimSpace(out.String()), nil
}

// read shows the lines of a file from one to another. Without a last line, it shows
// as many as fit.
func (w *workspace) read(name string, from, to int) (string, error) {
	name, lines, err := w.lines(name)
	if err != nil {
		return "", err
	}
	first := max(from, 1)
	if first > len(lines) {
		return "", fmt.Errorf("%s has only %d lines", name, len(lines))
	}
	if to != 0 && to < first {
		return "", fmt.Errorf("to is %d, which is before line %d", to, first)
	}
	end := len(lines)
	if to != 0 {
		end = min(to, end)
	}
	var out strings.Builder
	last := first - 1
	for last < end && last-first+1 < maxLines && out.Len() < maxOutput {
		fmt.Fprintf(&out, "%d\t%s\n", last+1, cut(lines[last]))
		last++
	}
	if last < len(lines) || first > 1 {
		fmt.Fprintf(&out, "[lines %d to %d of %d]", first, last, len(lines))
	}
	return out.String(), nil
}

// lines returns what a model may see of a file that it named, and the file's
// path in the project. Each line still has to be cut.
func (w *workspace) lines(name string) (string, []string, error) {
	name, err := w.inside(name)
	if err != nil {
		return "", nil, err
	}
	data, err := w.load(name)
	if err != nil {
		return "", nil, err
	}
	return name, strings.Split(strings.TrimSuffix(redact.Text(data), "\n"), "\n"), nil
}

func (w *workspace) load(name string) (string, error) {
	info, err := w.root.Stat(name)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "", fmt.Errorf("there is no file %s", name)
	case err != nil:
		return "", fmt.Errorf("%s cannot be read", name)
	case info.IsDir():
		return "", fmt.Errorf("%s is a folder; use %s with files %q", name, listTool, name+"/**")
	case !info.Mode().IsRegular() || info.Size() > triage.MaxFile:
		return "", fmt.Errorf("%s is too large to read", name)
	}
	data, err := w.root.ReadFile(name)
	if err != nil {
		return "", fmt.Errorf("%s cannot be read", name)
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return "", fmt.Errorf("%s is not a text", name)
	}
	return string(data), nil
}

func cut(line string) string {
	line = strings.TrimSuffix(strings.ToValidUTF8(line, "?"), "\r")
	if runes := []rune(line); len(runes) > maxLine {
		return string(runes[:maxLine]) + "…"
	}
	return line
}

// changes reports whether a tool changes the project. Its output is short.
func changes(tool string) bool { return tool == editTool || tool == writeTool }

// names returns the tools' names, for messages.
func names(tools []llm.Tool) string {
	list := make([]string, len(tools))
	for i, tool := range tools {
		list[i] = tool.Name
	}
	slices.Sort(list)
	return strings.Join(list, ", ")
}
