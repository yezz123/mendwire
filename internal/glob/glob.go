// Package glob matches slash-separated paths and package names against simple
// patterns.
package glob

import (
	"regexp"
	"strings"
)

// Match reports whether the name matches the pattern. "*" matches within one
// path segment, "**" matches across segments, and "?" matches one character. A
// pattern that names a directory also matches everything inside it.
func Match(pattern, name string) bool {
	// Without (?s), a name with a line break in it would match no "**".
	expression, err := regexp.Compile("(?s)^" + translate(strings.TrimSuffix(pattern, "/")) + "(/.*)?$")
	return err == nil && expression.MatchString(name)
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
