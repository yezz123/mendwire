// Package marker keeps small records in the text of pull requests and issues,
// inside an HTML comment that readers do not see. GitHub is Mendwire's only
// storage, so there is no database to run.
package marker

import (
	"encoding/json"
	"strings"
)

const (
	prefix = "<!-- mendwire "
	suffix = " -->"
)

// Append adds a record to a text. JSON escapes ">" and "<", so a record can
// never end the comment early. "@" is escaped too, so it mentions nobody.
func Append(text string, record any) (string, error) {
	data, err := json.Marshal(record)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(text, "\n") + "\n\n" + prefix + strings.ReplaceAll(string(data), "@", `\u0040`) + suffix + "\n", nil
}

// Read finds the record in a text. Anything unreadable counts as no record.
// The last one counts, because Append writes at the end.
func Read(text string, record any) bool {
	start := strings.LastIndex(text, prefix)
	if start < 0 {
		return false
	}
	data, _, found := strings.Cut(text[start+len(prefix):], suffix)
	return found && json.Unmarshal([]byte(data), record) == nil
}

// Strip returns a text without its record.
func Strip(text string) string {
	if start := strings.LastIndex(text, prefix); start >= 0 {
		return text[:start]
	}
	return text
}
