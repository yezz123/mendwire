package inventory

import (
	"bytes"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"slices"

	"github.com/BurntSushi/toml"
	"github.com/goccy/go-yaml"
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

	// YAML can take more than 200 times the size of its file in memory.
	maxYAML    = 8 << 20
	maxTokens  = 3_000_000 // its words and signs
	maxEntries = 50_000    // in one list or table
	maxMarks   = 10_000    // anchors, tags and aliases
	maxCopies  = 1_000_000 // of values, made by the aliases
)

var errShape = errors.New("nested too deeply, or with too many entries, to read it safely")

// decodeJSON reads a JSON file into a value. It takes only the exact names, as
// package managers do. json.Unmarshal also takes "Version" for "version", so a
// second entry could hide a package.
func decodeJSON(data []byte, into any) error {
	return jsonv2.Unmarshal(data, into, json.DefaultOptionsV1(), jsonv2.MatchCaseInsensitiveNames(false))
}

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

// decodeYAML reads the first document of a YAML file into a value.
func decodeYAML(data []byte, into any) error {
	if _, err := parseYAML(data); err != nil {
		return err
	}
	if err := yaml.Unmarshal(data, into); err != nil {
		return fmt.Errorf("invalid YAML: %w", err)
	}
	return nil
}

func parseYAML(data []byte) (*ast.File, error) {
	if len(data) > maxYAML {
		return nil, errShape
	}
	tokens := yamlTokens(data)
	if len(tokens) > maxTokens {
		return nil, errShape
	}
	if depth, entries, marks := yamlShape(tokens); depth > maxNesting || entries > maxEntries || marks > maxMarks {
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

// yamlShape returns how many levels a YAML file has, how many entries its
// longest list or table, and how many anchors, tags and aliases there are. Each
// of these can hide one more level or entry. The documents count as a list.
func yamlShape(tokens token.Tokens) (depth, entries, marks int) {
	bracket := yamlLevel{column: -1}
	levels := []yamlLevel{bracket} // the first one is for the documents
	outside := func() int {        // the innermost bracket that is open
		last := len(levels) - 1
		for levels[last] != bracket && last > 0 {
			last--
		}
		return last
	}
	enter := func(at int) { // the token with which an entry starts
		column, last := tokens[at].Position.Column, len(levels)-1
		for levels[last].column > column {
			last--
		}
		levels = levels[:last+1]
		if levels[last].column < column || inEmptyDash(tokens, at) {
			levels = append(levels, yamlLevel{column: column})
			last++
		}
		levels[last].entries++
		entries = max(entries, levels[last].entries)
	}
	for at, item := range tokens {
		switch item.Type {
		case token.DocumentHeaderType, token.DocumentEndType: // "---" and "..."
			levels = levels[:1]
			levels[0].entries++
			entries = max(entries, levels[0].entries)
		case token.SequenceEntryType, token.MappingKeyType: // "-" and "?"
			enter(at)
		case token.MappingValueType: // ":" behind a key
			enter(max(at-1, 0))
		case token.SequenceStartType, token.MappingStartType: // "[" and "{"
			levels = append(levels, bracket)
		case token.CollectEntryType: // ","
			levels = levels[:outside()+1]
		case token.SequenceEndType, token.MappingEndType: // "]" and "}"
			levels = levels[:max(outside(), 1)]
		case token.AnchorType, token.TagType, token.AliasType: // "&", "!" and "*"
			marks++
		default: // a value does not change the shape
		}
		depth = max(depth, len(levels)-1)
	}
	return depth, entries, marks
}

// A yamlLevel is a list or table around a place in a YAML file. The column in
// which its entries start tells it from the others.
type yamlLevel struct{ column, entries int }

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
