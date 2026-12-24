package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/goccy/go-yaml"
	"github.com/goccy/go-yaml/ast"
	"github.com/goccy/go-yaml/lexer"
	"github.com/goccy/go-yaml/token"
)

// FileNames lists the names Discover looks for, in order.
var FileNames = []string{"mendwire.yml", "mendwire.yaml", ".mendwire.yml", ".mendwire.yaml"}

// Discover loads the first configuration file found in dir, or returns the
// defaults with an empty path when there is none.
func Discover(dir string) (Config, string, error) {
	if info, err := os.Stat(dir); err != nil {
		return Config{}, "", err
	} else if !info.IsDir() {
		return Config{}, "", fmt.Errorf("%s is a file: name the folder of the project", dir)
	}
	for _, name := range FileNames {
		path := filepath.Join(dir, name)
		if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return Config{}, "", fmt.Errorf("find configuration: %w", err)
		}
		config, err := Load(path)
		return config, path, err
	}
	return Default(), "", nil
}

// Load reads and validates a file. Values it leaves out keep their defaults,
// and unknown keys are errors so that a typo cannot silently weaken a check.
func Load(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read configuration: %w", err)
	}
	config, err := Parse(path, data)
	if err != nil {
		return Config{}, err
	}
	var problems []error
	if err := readPeople(&config, filepath.Dir(path)); err != nil {
		problems = append(problems, fmt.Errorf("%s: %w", path, err))
	}
	for i := range config.Repositories {
		if err := config.Repositories[i].readNotes(filepath.Dir(path)); err != nil {
			problems = append(problems, fmt.Errorf("%s: repositories[%d]: notes: %w", path, i, err))
		}
		if err := config.Repositories[i].checkAnswers(filepath.Dir(path)); err != nil {
			problems = append(problems, fmt.Errorf("%s: repositories[%d]: answers: %w", path, i, err))
		}
	}
	return config, errors.Join(problems...)
}

// maxNotes keeps the notes short, because the agent reads them with every
// question.
const maxNotes = 4000

func (r *Repository) readNotes(dir string) (err error) {
	r.Facts, err = readText(dir, r.Notes, maxNotes)
	return err
}

// readText returns the text of a file that people wrote, or nothing when the
// setting names none.
func readText(dir, name string, limit int) (string, error) {
	data, err := readBeside(dir, name, limit)
	return strings.TrimSpace(string(data)), err
}

// readBeside reads a file that has to be next to the configuration, or below.
func readBeside(dir, name string, limit int) ([]byte, error) {
	if name == "" {
		return nil, nil
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	data, err := root.ReadFile(filepath.FromSlash(name))
	switch {
	case err != nil:
		return nil, err
	case len(data) > limit:
		return nil, fmt.Errorf("%s has %d bytes, and the limit is %d", name, len(data), limit)
	}
	return data, nil
}

// checkAnswers makes sure that the answers file is next to the configuration, or
// below. The eval reads it itself.
func (r *Repository) checkAnswers(dir string) error {
	if r.Answers == "" {
		return nil
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	info, err := root.Stat(filepath.FromSlash(r.Answers))
	switch {
	case err != nil:
		return err
	case !info.Mode().IsRegular():
		return fmt.Errorf("%s is not a file", r.Answers)
	}
	return nil
}

// Parse decodes and validates the contents of a file.
func Parse(path string, data []byte) (Config, error) {
	data = bytes.TrimPrefix(data, []byte("\ufeff"))             // a byte order mark would be part of the first key
	data = bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n")) // the YAML package counts a comment before \r\n as two lines
	config := Default()
	config.Version = 0 // the file has to name it
	err := yaml.NewDecoder(bytes.NewReader(data), yaml.Strict()).Decode(&config)
	empty := errors.Is(err, io.EOF)
	if err != nil && !empty {
		return Config{}, mistake(path, err)
	}
	switch count := countDocuments(data); {
	case count == 0:
		return Config{}, fmt.Errorf(`%s is empty: add at least "version: 1"`, path)
	case count > 1 || empty:
		return Config{}, fmt.Errorf("%s has more than one YAML document, and only the first is read; remove the --- or ... in the middle", path)
	}
	if err := config.Validate(); err != nil {
		return Config{}, fmt.Errorf("%s: %w", path, err)
	}
	return config, nil
}

// mistake says what is wrong in a YAML file, and where. It does not show the
// line, as the YAML package would, because a secret can stand in it.
func mistake(path string, err error) error {
	found, ok := errors.AsType[yaml.Error](err)
	if !ok || found.GetToken() == nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	message := found.GetMessage()
	if wanted := expected(err); wanted != "" {
		message = "this must be " + wanted
	}
	at := found.GetToken().Position
	return fmt.Errorf("%s:%d:%d: %s", path, at.Line, at.Column, message)
}

// expected says in plain words what a setting takes, or returns "" when the
// mistake is another one.
func expected(err error) string {
	if value, ok := errors.AsType[*yaml.TypeError](err); ok {
		return map[reflect.Kind]string{
			reflect.Bool: "true or false", reflect.Int: "a whole number", reflect.Float64: "a number",
			reflect.Int64: "a time such as 20m", reflect.String: "a text",
		}[value.DstType.Kind()]
	}
	if several, ok := errors.AsType[*yaml.UnexpectedNodeTypeError](err); ok {
		return map[ast.NodeType]string{ast.SequenceType: "a list", ast.MappingType: "a group of settings"}[several.Expected]
	}
	return ""
}

// countDocuments returns how many YAML documents of a file say something. The
// decoder reads the first one, even when it is empty, and does not mention the
// others. Decoding again would not find them all, because the decoder drops what
// follows an empty document.
func countDocuments(data []byte) int {
	count, inside, directive := 0, false, 0
	for _, item := range lexer.Tokenize(string(data)) {
		switch line := item.Position.Line; {
		case item.Type == token.DocumentHeaderType, item.Type == token.DocumentEndType:
			inside = false
		case item.Type == token.DirectiveType:
			directive = line // such as "%YAML 1.2", which is several tokens
		case !inside && item.Type != token.CommentType && line != directive:
			count, inside = count+1, true
		}
	}
	return count
}
