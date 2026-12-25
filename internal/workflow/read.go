package workflow

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/goccy/go-yaml"
	"github.com/goccy/go-yaml/ast"

	"github.com/yezz123/mendwire/internal/inventory"
)

// file is a workflow, as lines and as what they mean.
type file struct {
	lines   []string
	newline string
	// values is the whole file, as GitHub reads it.
	values map[string]any
	// first is the line of the first setting, and jobsLine that of the jobs.
	first, jobsLine int
	permissions     *setting
	jobs            []job
}

type job struct {
	name        string
	line        int
	uses        *setting // for one that calls another workflow
	permissions *setting
	steps       []step
}

type step struct {
	job, index int // where it is
	line       int
	uses, with *setting
	run        string
}

// setting is a key with its value.
type setting struct {
	line, column int
	text         string // of a value that is one word
	inner        []*ast.MappingValueNode
}

// document finds the lines that begin or end a YAML document.
var document = regexp.MustCompile(`(?m)^(---|\.\.\.)`)

// parse reads a workflow. It refuses what would make it hard to say what one line
// means: names for parts of the file, several documents, and mixed line ends.
func parse(content []byte) (*file, error) {
	if len(content) > maxSize {
		return nil, errTooLong
	}
	if !utf8.Valid(content) || bytes.ContainsRune(content, '\uFEFF') {
		return nil, errors.New("the file is not plain UTF-8")
	}
	f := &file{newline: "\n"}
	if bytes.Contains(content, []byte("\r")) {
		f.newline = "\r\n"
		if bytes.Count(content, []byte("\r\n")) != bytes.Count(content, []byte("\n")) || bytes.Count(content, []byte("\r")) != bytes.Count(content, []byte("\n")) {
			return nil, errors.New("the lines of the file end in different ways")
		}
		content = bytes.ReplaceAll(content, []byte("\r\n"), []byte("\n")) // the YAML package counts them wrong
	}
	f.lines = strings.Split(string(content), "\n")
	if starts := document.FindAllIndex(content, -1); len(starts) > 1 || len(starts) == 1 && !onlyComments(content[:starts[0][0]]) {
		return nil, errors.New("the file has several documents")
	}
	parsed, err := inventory.ParseYAML(content)
	if err != nil {
		return nil, err
	}
	if len(parsed.Docs) != 1 || parsed.Docs[0].Body == nil {
		return nil, errors.New("the file is empty")
	}
	body := parsed.Docs[0].Body
	names := &marks{}
	ast.Walk(names, body)
	if names.found {
		return nil, errors.New("the file uses anchors or tags of YAML")
	}
	if err := yaml.NodeToValue(body, &f.values); err != nil {
		return nil, fmt.Errorf("invalid YAML: %w", err)
	}
	f.structure(body)
	if len(f.jobs) == 0 {
		return nil, errors.New("the file has no jobs")
	}
	return f, nil
}

func onlyComments(text []byte) bool {
	for line := range bytes.Lines(text) {
		if line = bytes.TrimSpace(line); len(line) > 0 && line[0] != '#' {
			return false
		}
	}
	return true
}

// marks looks for what lets one part of a file change the meaning of another.
type marks struct{ found bool }

// Visit implements ast.Visitor.
func (m *marks) Visit(node ast.Node) ast.Visitor {
	switch node.Type() {
	case ast.AnchorType, ast.AliasType, ast.TagType, ast.MergeKeyType, ast.MappingKeyType, ast.DirectiveType:
		m.found = true
	default:
	}
	return m
}

// structure notes where the settings are that a repair can change.
func (f *file) structure(body ast.Node) {
	for i, entry := range entries(body) {
		found := newSetting(entry)
		if i == 0 {
			f.first = found.line
		}
		switch key(entry) {
		case "permissions":
			f.permissions = found
		case "jobs":
			f.jobsLine = found.line
			for _, inner := range found.inner {
				f.jobs = append(f.jobs, newJob(len(f.jobs), inner))
			}
		}
	}
}

func newJob(index int, node *ast.MappingValueNode) job {
	made := job{name: key(node), line: node.Key.GetToken().Position.Line}
	for _, entry := range entries(node.Value) {
		switch key(entry) {
		case "uses":
			made.uses = newSetting(entry)
		case "permissions":
			made.permissions = newSetting(entry)
		case "steps":
			list, ok := entry.Value.(*ast.SequenceNode)
			if !ok {
				continue
			}
			for i, value := range list.Values {
				made.steps = append(made.steps, newStep(index, i, value))
			}
		}
	}
	return made
}

func newStep(job, index int, node ast.Node) step {
	made := step{job: job, index: index}
	for i, entry := range entries(node) {
		found := newSetting(entry)
		if i == 0 {
			made.line = found.line
		}
		switch key(entry) {
		case "uses":
			made.uses = found
		case "with":
			made.with = found
		case "run":
			made.run = found.text
		}
	}
	return made
}

func newSetting(entry *ast.MappingValueNode) *setting {
	at := entry.Key.GetToken().Position
	found := &setting{line: at.Line, column: at.Column, inner: entries(entry.Value)}
	switch value := entry.Value.(type) {
	case *ast.StringNode:
		found.text = value.Value
	case *ast.LiteralNode:
		found.text = value.Value.Value
	}
	return found
}

func key(entry *ast.MappingValueNode) string { return entry.Key.GetToken().Value }

// entries returns what is in a table.
func entries(node ast.Node) []*ast.MappingValueNode {
	switch node := node.(type) {
	case *ast.MappingNode:
		return node.Values
	case *ast.MappingValueNode:
		return []*ast.MappingValueNode{node}
	}
	return nil
}

// has reports whether a table holds a key.
func (s *setting) has(name string) bool {
	return s != nil && slices.ContainsFunc(s.inner, func(entry *ast.MappingValueNode) bool { return key(entry) == name })
}

// line returns a line by its number, which starts at 1.
func (f *file) line(number int) string {
	if number < 1 || number > len(f.lines) {
		return ""
	}
	return f.lines[number-1]
}
