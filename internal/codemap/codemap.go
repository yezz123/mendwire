// Package codemap answers questions about a project from a map of its code, so
// that a model has to read less. Graphify (https://github.com/Graphify-Labs/graphify)
// draws the map. It reads the code of strangers, so it runs without keys, without
// a language model, with little time, and writes only into a folder of its own.
package codemap

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/execx"
)

// Program is the name of Graphify's command.
const Program = "graphify"

const (
	drawingTime = time.Minute
	maxSize     = 256 << 20 // bytes of the file with the map
	maxParts    = 200       // in one outline
	maxNames    = 20        // that fit a question
	maxAnswered = 5         // of them that get a full answer
	maxUses     = 60        // in one answer
	maxPlaces   = 5         // of one use
)

// Map is a map of the code of one project. It can miss code.
type Map struct {
	files map[string][]*part // by path, in the order of their lines
	parts []*part
}

// part is a function, a class, a file or something else with a name.
type part struct {
	name  string // such as "Flask.make_response", or the path of a file
	short string // such as "make_response"
	file  string // empty for a part of another package
	first int    // its first line
	last  int    // the line before the next part; 0 when it goes on to the end of the file
	whole bool   // whether it is a file
	users []use
}

// use is a part that calls another one, or needs it in another way.
type use struct {
	by    *part
	how   string
	file  string
	lines []int
}

// uses are the relations that lead from one part of the code to another, in the
// words for a model.
var uses = map[string]string{
	"calls": "calls it", "indirect_call": "may call it", "dispatches_to": "may call it", "references": "uses it", "uses": "uses it",
	"inherits": "is based on it", "imports": "imports it", "imports_from": "imports it", "re_exports": "passes it on", "includes": "includes it",
}

// Draw lets Graphify draw a map of the project in dir.
func Draw(ctx context.Context, runner execx.Runner, dir string) (*Map, error) {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	scratch, err := os.MkdirTemp("", "mendwire-map-") // never the project, which may bring a map of its own
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(scratch)
	_, err = runner.Run(ctx, execx.Command{
		Dir: scratch, Name: Program, Args: []string{"extract", dir, "--code-only", "--out", scratch},
		Env: []string{"GRAPHIFY_BACKEND=none", "GRAPHIFY_QUERY_LOG_DISABLE=1"}, Timeout: drawingTime,
	})
	if err != nil {
		return nil, err
	}
	file, err := os.Open(filepath.Join(scratch, "graphify-out", "graph.json"))
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return Read(file)
}

// spot is a line as Graphify writes it, such as "L54".
type spot int

// UnmarshalJSON implements json.Unmarshaler. Anything else is no line.
func (s *spot) UnmarshalJSON(data []byte) error {
	var text string
	if json.Unmarshal(data, &text) == nil && strings.HasPrefix(text, "L") {
		if line, err := strconv.Atoi(text[1:]); err == nil && line > 0 {
			*s = spot(line)
		}
	}
	return nil
}

type place struct {
	File string `json:"source_file"`
	Line spot   `json:"source_location"`
}

// Read reads the file that Graphify writes.
func Read(from io.Reader) (*Map, error) {
	var graph struct {
		Nodes []struct {
			ID    string `json:"id"`
			Label string `json:"label"`
			Type  string `json:"file_type"`
			place
		} `json:"nodes"`
		Links []struct {
			Source   string `json:"source"`
			Target   string `json:"target"`
			Relation string `json:"relation"`
			place
			Also []place `json:"also_seen"`
		} `json:"links"`
	}
	limited := &io.LimitedReader{R: from, N: maxSize}
	if err := json.NewDecoder(limited).Decode(&graph); err != nil {
		if limited.N <= 0 {
			return nil, errors.New("the map is too large")
		}
		return nil, fmt.Errorf("the map cannot be read: %w", err)
	}
	m := &Map{files: map[string][]*part{}}
	known, outside := map[string]*part{}, map[string]*part{}
	for _, node := range graph.Nodes {
		if node.Type == "rationale" || node.Label == "" || known[node.ID] != nil { // comments are no code
			continue
		}
		p := &part{name: oneLine(node.Label), file: oneLine(node.File), first: int(node.Line)}
		p.whole = p.first == 1 && (p.file == p.name || strings.HasSuffix(p.file, "/"+p.name) || strings.HasSuffix(p.file, "/"+filepath.Base(p.name)))
		p.short = strings.TrimPrefix(strings.TrimSuffix(p.name, "()"), ".")
		p.name = p.short
		if p.whole {
			p.name = p.file
		}
		if p.file == "" { // Graphify has one for each file that imports it
			if same := outside[p.name]; same != nil {
				known[node.ID] = same
				continue
			}
			outside[p.name] = p
		}
		known[node.ID] = p
		m.parts = append(m.parts, p)
		if p.file != "" && !p.whole && p.first > 0 {
			m.files[p.file] = append(m.files[p.file], p)
		}
	}
	for _, link := range graph.Links {
		from, to := known[link.Source], known[link.Target]
		if from == nil || to == nil || from == to {
			continue
		}
		if link.Relation == "method" && !from.whole && to.name == to.short {
			to.name = from.short + "." + to.short
		}
		how, found := uses[link.Relation]
		if !found {
			continue
		}
		u := use{by: from, how: how, file: cmp.Or(oneLine(link.File), from.file)}
		for _, seen := range append(link.Also, link.place) {
			if seen.Line > 0 && (seen.File == "" || oneLine(seen.File) == u.file) {
				u.lines = append(u.lines, int(seen.Line))
			}
		}
		slices.Sort(u.lines)
		u.lines = slices.Compact(u.lines)
		to.users = append(to.users, u)
	}
	for _, parts := range m.files {
		slices.SortStableFunc(parts, func(a, b *part) int { return cmp.Compare(a.first, b.first) })
		for i, p := range parts {
			for _, next := range parts[i+1:] {
				if next.first > p.first {
					p.last = next.first - 1
					break
				}
			}
		}
	}
	slices.SortStableFunc(m.parts, func(a, b *part) int {
		return cmp.Or(cmp.Compare(a.file, b.file), cmp.Compare(a.first, b.first), cmp.Compare(a.name, b.name))
	})
	return m, nil
}

// lines says where a part is.
func (p *part) lines() string {
	switch {
	case p.last == 0:
		return fmt.Sprintf("%d to the end", p.first)
	case p.last <= p.first:
		return strconv.Itoa(p.first)
	}
	return fmt.Sprintf("%d-%d", p.first, p.last)
}

// Outline lists the parts of a file with their lines. It returns an error when the
// map does not show any.
func (m *Map) Outline(file string) (string, error) {
	parts := m.files[file]
	if len(parts) == 0 {
		return "", fmt.Errorf("the map shows no functions or classes in %s", file)
	}
	var out strings.Builder
	for _, p := range parts[:min(len(parts), maxParts)] {
		fmt.Fprintf(&out, "%s\t%s\n", p.lines(), p.name)
	}
	if len(parts) > maxParts {
		fmt.Fprintf(&out, "[%d of %d parts]\n", maxParts, len(parts))
	}
	return out.String(), nil
}

// Callers lists the code that calls a function, or needs a class or a file. The
// name can start with a path, as in "src/app.py::main". Files that are closed stay
// out of the answer.
func (m *Map) Callers(name string, closed func(file string) bool) (string, error) {
	found := m.find(name, closed)
	switch {
	case len(found) == 0:
		return "", fmt.Errorf("the map does not show %q", name)
	case len(found) > maxAnswered && !strings.Contains(name, "::"):
		return choice(name, found), nil
	}
	var out strings.Builder
	left := maxUses
	for i, p := range found {
		if i == maxAnswered {
			fmt.Fprintf(&out, "[%d more parts have this name]\n", len(found)-i)
			break
		}
		switch {
		case p.file == "":
			fmt.Fprintf(&out, "%s, of another package:\n", p.name)
		case p.whole:
			fmt.Fprintf(&out, "%s:\n", p.name)
		default:
			fmt.Fprintf(&out, "%s, %s lines %s:\n", p.name, p.file, p.lines())
		}
		users := slices.DeleteFunc(slices.Clone(p.users), func(u use) bool { return closed(u.file) })
		slices.SortStableFunc(users, func(a, b use) int { // tests say little about a running program
			return cmp.Or(compareBool(test.MatchString(a.file), test.MatchString(b.file)), cmp.Compare(a.file, b.file), cmp.Compare(first(a.lines), first(b.lines)))
		})
		for i, u := range users {
			if left == 0 {
				fmt.Fprintf(&out, "  [%d more]\n", len(users)-i)
				break
			}
			left--
			fmt.Fprintf(&out, "  %s\n", u)
		}
		if len(users) == 0 {
			fmt.Fprintln(&out, "  the map shows no use of it")
		}
	}
	return out.String(), nil
}

// choice asks for one of many parts that have the same name.
func choice(name string, found []*part) string {
	var full []string
	for _, p := range found {
		if p.file != "" {
			full = append(full, p.file+"::"+p.short)
		}
	}
	full = slices.Compact(full) // they are sorted by file
	var out strings.Builder
	fmt.Fprintf(&out, "%d parts of the code fit %q. Ask for one of them:\n", len(found), name)
	for _, one := range full[:min(len(full), maxNames)] {
		fmt.Fprintln(&out, one)
	}
	if len(full) > maxNames {
		fmt.Fprintf(&out, "[%d of %d]\n", maxNames, len(full))
	}
	return out.String()
}

func (u use) String() string {
	where := u.file
	if len(u.lines) > 0 {
		var lines []string
		for _, line := range u.lines[:min(len(u.lines), maxPlaces)] {
			lines = append(lines, strconv.Itoa(line))
		}
		where += ":" + strings.Join(lines, ",")
	}
	if len(u.lines) > maxPlaces {
		where += ",…"
	}
	if u.by.whole || u.by.file != u.file || u.by.first == 0 {
		return where + " " + u.how
	}
	return fmt.Sprintf("%s %s %s (lines %s)", where, u.by.name, u.how, u.by.lines())
}

// find returns the parts that a name fits. One with another case only counts when
// there is no better one.
func (m *Map) find(name string, closed func(file string) bool) []*part {
	name = strings.TrimSpace(name)
	file, name, split := strings.Cut(name, "::")
	if !split {
		file, name = "", file
	}
	name = strings.TrimPrefix(strings.TrimSuffix(name, "()"), ".")
	if name == "" {
		return nil
	}
	fits := func(same func(a, b string) bool) []*part {
		var found []*part
		for _, p := range m.parts {
			switch {
			case file != "" && p.file != file && !strings.HasSuffix(p.file, "/"+file), p.file != "" && closed(p.file):
			case same(p.name, name), !p.whole && same(p.short, name), p.file == "" && ends(p.name, name, same):
				if p.file != "" || len(p.users) > 0 {
					found = append(found, p)
				}
			}
		}
		return found
	}
	if found := fits(func(a, b string) bool { return a == b }); len(found) > 0 {
		return found
	}
	return fits(strings.EqualFold)
}

// ends reports whether the name of something from another package, such as
// "github.com/spf13/pflag.FlagSet", ends with this one.
func ends(whole, name string, same func(a, b string) bool) bool {
	cut := len(whole) - len(name)
	return cut > 0 && strings.ContainsRune("./", rune(whole[cut-1])) && same(whole[cut:], name)
}

// test matches the paths of tests in most languages.
var test = regexp.MustCompile(`(?i)(^|/)(tests?|specs?|__tests__|testdata)/|(^|/)(test_|conftest)[^/]*$|[._-](test|spec)s?\.[^/]+$`)

func compareBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	}
	return -1
}

func first(lines []int) int {
	if len(lines) == 0 {
		return 0
	}
	return lines[0]
}

// oneLine keeps a name from the code from looking like more than one line of an
// answer.
func oneLine(name string) string {
	const longest = 200 // characters
	name = strings.Join(strings.Fields(strings.ToValidUTF8(name, "?")), " ")
	if runes := []rune(name); len(runes) > longest {
		return string(runes[:longest]) + "…"
	}
	return name
}
