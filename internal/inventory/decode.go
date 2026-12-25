package inventory

import (
	"bytes"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"slices"

	"github.com/BurntSushi/toml"
	"github.com/goccy/go-yaml/ast"
	"github.com/goccy/go-yaml/lexer"
	yamlparser "github.com/goccy/go-yaml/parser"
	"github.com/goccy/go-yaml/token"
)

// The libraries for TOML and YAML have no limits. They call themselves for each
// level of a file, and the one for YAML also for each key of a table. A program
// in Go ends when that goes too far, and with it the scan of all the other
// projects. A smaller file can still take all of the memory, or days. So the
// shape of a file is checked first. No package manager comes near these limits.
const (
	maxNesting = 50        // lists and tables within each other
	maxTables  = 1_000_000 // in a TOML file
	maxTokens  = 3_000_000 // the words and signs of a YAML file
	maxEntries = 50_000    // in one list or table
	maxMarks   = 10_000    // the signs & ! * and ? in a YAML file
	maxPaths   = 200 << 20 // letters in the paths of a YAML file; this also limits the levels that tags hide
	maxCopies  = 1_000_000 // of values, made by the aliases
)

var errShape = errors.New("nested too deeply, or with too many entries or too long keys, to read it safely")

// decodeJSON reads a JSON file into a value. It takes only the exact names, as
// package managers do. json.Unmarshal also takes "Version" for "version", so a
// second entry could hide a package.
func decodeJSON(data []byte, into any) error {
	return jsonv2.Unmarshal(data, into, json.DefaultOptionsV1(), jsonv2.MatchCaseInsensitiveNames(false))
}

// jsonText returns a value that is a text, and "" for any other.
func jsonText(value json.RawMessage) string {
	var text string
	_ = json.Unmarshal(value, &text)
	return text
}

// DecodeTOML reads a TOML file that a stranger could have written.
func DecodeTOML(data []byte, into any) error { return decodeTOML(data, into) }

// decodeTOML reads a TOML file into a value with names for JSON. The library also
// takes "Version" for "version", and leaves it to chance which one counts.
func decodeTOML(data []byte, into any) error {
	if depth, tables := tomlShape(data); depth > maxNesting || tables > maxTables {
		return errShape
	}
	var content map[string]any
	if err := toml.Unmarshal(data, &content); err != nil {
		return err
	}
	text, err := json.Marshal(content)
	if err != nil {
		return err
	}
	return decodeJSON(text, into)
}

// tomlShape returns how many levels a TOML file has, and how many lists and
// tables. Each dot in a key makes a table, too.
func tomlShape(data []byte) (depth, tables int) {
	var around []int // the level outside of each open bracket
	level, dots := 0, 0
	for at := 0; at < len(data); at++ {
		switch data[at] {
		case '#':
			end := bytes.IndexByte(data[at:], '\n')
			if end < 0 {
				return depth, tables
			}
			at += end - 1
		case '"', '\'':
			at += tomlString(data[at:]) - 1
		case '[', '{':
			around = append(around, level)
			level, dots = level+dots+1, 0
			tables++
		case ']', '}':
			if last := len(around) - 1; last >= 0 {
				level, around = around[last], around[:last]
			}
			dots = 0
		case '.':
			dots++
			tables++
		case ',', '\n':
			dots = 0
		}
		depth = max(depth, level+dots)
	}
	return depth, tables
}

// tomlString returns the length of the string at the start of data.
func tomlString(data []byte) int {
	quote, at := data[0], 1
	long := bytes.HasPrefix(data, []byte{quote, quote, quote})
	if long {
		at = 3
	}
	for ; at < len(data); at++ {
		switch {
		case data[at] == '\\' && quote == '"':
			at++ // an escaped quote does not end the string
		case data[at] == '\n' && !long:
			return at // it has no end, and that is an error for the library
		case data[at] != quote:
		case !long:
			return at + 1
		case bytes.HasPrefix(data[at:], data[:3]):
			return len(data) - len(bytes.TrimLeft(data[at:], string(quote))) // """"" is one or two quotes and the end
		}
	}
	return len(data)
}

// ParseYAML reads the documents of a YAML file from a project. It refuses one
// that would take too much memory or time, or end the program.
func ParseYAML(data []byte) (*ast.File, error) {
	tokens := yamlTokens(data)
	if len(tokens) > maxTokens {
		return nil, errShape
	}
	if shape := measureYAML(tokens); shape.tooLarge() {
		return nil, errShape
	}
	file, err := yamlparser.Parse(tokens, 0)
	if err != nil {
		return nil, fmt.Errorf("invalid YAML: %w", err)
	}
	aliases := yamlAliases{sizes: map[string]int{}}
	for _, document := range file.Docs {
		aliases.size(document.Body)
	}
	if aliases.copies > maxCopies {
		return nil, errShape
	}
	return file, nil
}

// yamlTokens returns the parts of a YAML file, without its comments.
func yamlTokens(data []byte) token.Tokens {
	return slices.DeleteFunc(lexer.Tokenize(string(data)), func(item *token.Token) bool {
		return item.Type == token.CommentType
	})
}

// A yamlShape says how large a YAML file is once it is read.
type yamlShape struct {
	depth   int         // how many lists and tables are within each other
	entries int         // of the longest list or table; the documents count as a list
	marks   int         // the signs & ! * and ?; each can hide another entry, or more levels: see maxPaths
	paths   int         // the letters in the paths of all words and signs
	levels  []yamlLevel // around the last word or sign
}

// A yamlLevel is a list or table around a place in a YAML file.
type yamlLevel struct {
	column  int // in which its entries start; it tells one level from another
	entries int
	// The library stores the path of each value, such as $.packages.ui.version.
	// So a long key counts again for everything below it. These are the letters in
	// the path of the level, of its last key, and of its last entry.
	outside, key, path int
}

// yamlBracket is the column of a list or table in brackets, and of the documents.
const yamlBracket = -1

func (s *yamlShape) tooLarge() bool {
	return s.depth > maxNesting || s.entries > maxEntries || s.marks > maxMarks || s.paths > maxPaths
}

// measureYAML looks only at the words and signs, before the library builds
// anything from them. It stops at the first limit.
func measureYAML(tokens token.Tokens) yamlShape {
	shape := yamlShape{levels: []yamlLevel{{column: yamlBracket, path: len("$")}}}
	for at, item := range tokens {
		if shape.tooLarge() {
			break
		}
		switch item.Type {
		case token.DocumentHeaderType, token.DocumentEndType: // "---" and "..."
			shape.levels = shape.levels[:1]
			shape.count()
		case token.MappingKeyType: // "?"
			shape.marks++
			shape.enter(tokens, at)
		case token.SequenceEntryType: // "-"
			shape.enter(tokens, at)
		case token.MappingValueType: // ":" behind a key
			shape.enter(tokens, max(at-1, 0))
		case token.SequenceStartType, token.MappingStartType: // "[" and "{"
			path := shape.last().path
			shape.levels = append(shape.levels, yamlLevel{column: yamlBracket, outside: path, path: path + indexLetters})
		case token.CollectEntryType: // ","
			shape.levels = shape.levels[:shape.bracket()+1]
		case token.SequenceEndType, token.MappingEndType: // "]" and "}"
			shape.levels = shape.levels[:max(shape.bracket(), 1)]
		case token.AnchorType, token.TagType, token.AliasType: // "&", "!" and "*"
			shape.marks++
		default: // a value does not change the shape
		}
		shape.depth = max(shape.depth, len(shape.levels)-1)
		shape.paths += shape.last().path
	}
	return shape
}

// indexLetters is room for the number of an entry in a path, such as [12345].
const indexLetters = 8

func (s *yamlShape) last() *yamlLevel { return &s.levels[len(s.levels)-1] }

// bracket returns the place of the innermost bracket that is open.
func (s *yamlShape) bracket() int {
	last := len(s.levels) - 1
	for s.levels[last].column != yamlBracket {
		last--
	}
	return last
}

func (s *yamlShape) count() {
	s.last().entries++
	s.entries = max(s.entries, s.last().entries)
}

// enter begins an entry with the token at a place.
func (s *yamlShape) enter(tokens token.Tokens, at int) {
	first := yamlEntryStart(tokens, at)
	column, before := tokens[first].Position.Column, s.last().path
	for s.last().column > column {
		s.levels = s.levels[:len(s.levels)-1]
	}
	if s.last().column < column || inEmptyDash(tokens, first) {
		s.levels = append(s.levels, yamlLevel{column: column, outside: s.last().path})
	}
	s.count()
	level := s.last()
	if first > 0 && (isYAMLMark(tokens, first-1) || tokens[first-1].Type == token.MappingKeyType) {
		level.outside = max(level.outside, before) // below "- !tag", the next key belongs to the tag
	}
	if tokens[at].Type == token.SequenceEntryType { // it can start in the column of the key above it
		level.path = max(level.key, level.outside) + indexLetters
		return
	}
	level.key = level.outside + yamlKeyLetters(tokens[at:])
	level.path = level.key
}

// yamlEntryStart returns the place of what stands before the first word of an
// entry and belongs to it: the sign of an alias or a block of text, and the
// anchors and tags in the same line.
func yamlEntryStart(tokens token.Tokens, at int) int {
	for ; at > 0; at-- {
		switch before := tokens[at-1]; {
		case before.Type == token.AliasType, before.Type == token.LiteralType, before.Type == token.FoldedType:
		case isYAMLMark(tokens, at-1) && before.Position.Line == tokens[at].Position.Line:
		default:
			return at
		}
	}
	return at
}

// yamlKeyLetters returns how many letters the key at the start of some tokens
// adds to a path, with the dot and the quotes.
func yamlKeyLetters(tokens token.Tokens) int {
	for at, item := range tokens {
		if item.Type != token.MappingKeyType && !isYAMLMark(tokens, at) { // "? !tag key" has it behind them
			return len(item.Value) + len(".''")
		}
	}
	return 0
}

// isYAMLMark tells whether a token is a tag, or the sign or the name of an anchor.
func isYAMLMark(tokens token.Tokens, at int) bool {
	kind := tokens[at].Type
	return kind == token.TagType || kind == token.AnchorType || at > 0 && tokens[at-1].Type == token.AnchorType
}

// inEmptyDash tells whether an entry starts below a "-" without a value, in the
// same column. The library takes it for that value.
func inEmptyDash(tokens token.Tokens, at int) bool {
	return at > 0 && tokens[at].Type != token.SequenceEntryType &&
		tokens[at-1].Type == token.SequenceEntryType &&
		tokens[at-1].Position.Column == tokens[at].Position.Column
}

// yamlAliases counts what the aliases of a YAML file repeat.
type yamlAliases struct {
	sizes  map[string]int // of the values that have a name
	copies int
}

// size returns the number of values in a node, with all that aliases add to it.
func (a *yamlAliases) size(node ast.Node) int {
	size := 1
	switch node := node.(type) {
	case *ast.AnchorNode:
		size = a.size(node.Value)
		a.sizes[node.Name.GetToken().Value] = size
	case *ast.AliasNode:
		size = max(size, a.sizes[node.Value.GetToken().Value])
		a.copies += size
	case *ast.TagNode:
		size = a.size(node.Value)
	case *ast.MappingKeyNode:
		size = a.size(node.Value)
	case *ast.MappingNode:
		for _, entry := range node.Values {
			size += a.size(entry)
		}
	case *ast.MappingValueNode:
		size = a.size(node.Key) + a.size(node.Value)
	case *ast.SequenceNode:
		for _, entry := range node.Values {
			size += a.size(entry)
		}
	}
	return min(size, maxCopies+1) // it can double with every line
}
