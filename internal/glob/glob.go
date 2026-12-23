// Package glob matches slash-separated paths and package names against simple
// patterns.
package glob

import (
	"regexp"
	"strings"
	"sync"
)

// expressions keeps the expression of each pattern, because a walk matches the
// same few patterns against every file.
var expressions sync.Map

// Match reports whether the name matches the pattern. "*" matches within one
// path segment, "**" matches across segments, and "?" matches one character. A
// pattern that names a directory also matches everything inside it.
func Match(pattern, name string) bool {
	expression := compiled(pattern)
	return expression != nil && expression.MatchString(name)
}

// MatchAny reports whether the name matches at least one pattern.
func MatchAny(patterns []string, name string) bool {
	for _, pattern := range patterns {
		if Match(pattern, name) {
			return true
		}
	}
	return false
}

// FoldCase makes names equal that macOS and Windows take for the same file, such
// as .Claude and .claude. Upper case comes first, because macOS also takes "ſ" for
// "s", and only "S" is the upper case of both. A pattern for such a name has to be
// in lower case.
func FoldCase(name string) string { return strings.ToLower(strings.ToUpper(name)) }

// compiled returns the expression of a pattern, or nil for a pattern that is not
// valid UTF-8.
func compiled(pattern string) *regexp.Regexp {
	if known, ok := expressions.Load(pattern); ok {
		return known.(*regexp.Regexp)
	}
	// Without (?s), a name with a line break in it would match no "**".
	expression, _ := regexp.Compile("(?s)^" + translate(strings.TrimSuffix(pattern, "/")) + "(/.*)?$")
	expressions.Store(pattern, expression)
	return expression
}

func translate(pattern string) string {
	var out strings.Builder
	for i := 0; i < len(pattern); i++ {
		switch {
		case strings.HasPrefix(pattern[i:], "**/"):
			out.WriteString("(.*/)?")
			i += 2
		case strings.HasPrefix(pattern[i:], "**"):
			out.WriteString(".*")
			i++
		case pattern[i] == '*':
			out.WriteString("[^/]*")
		case pattern[i] == '?':
			out.WriteString("[^/]")
		default:
			out.WriteString(regexp.QuoteMeta(pattern[i : i+1]))
		}
	}
	return out.String()
}
