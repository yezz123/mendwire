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
func Read(text string, record any) bool {
	data, found := find(text)
	return found && json.Unmarshal([]byte(data), record) == nil
}

// Same reports whether two texts hold the same record.
func Same(a, b string) bool {
	first, found := find(a)
	second, also := find(b)
	return found && also && first == second
}

// find returns the record of a text as it is written. The last one counts,
// because Append writes at the end.
func find(text string) (data string, found bool) {
	_, rest, _ := strings.CutLast(text, prefix)
	data, _, found = strings.Cut(rest, suffix)
	return data, found
}

// Strip returns a text without its record. It keeps what people wrote below.
func Strip(text string) string {
	above, rest, _ := strings.CutLast(text, prefix)
	_, below, _ := strings.Cut(rest, suffix)
	return above + strings.TrimLeft(below, "\r\n")
}
