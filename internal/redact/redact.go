// Package redact hides credentials in text that others will read, such as logs
// and answers of a model.
package redact

import (
	"regexp"
	"strings"
)

// Removed stands in the place of a credential.
const Removed = "[removed]"

// credential matches well-known kinds. The agent is told not to repeat any, and
// this catches the obvious ones.
var credential = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)|` +
	`\b(?:sk-ant-|sk_live_|gh[pousr]_|github_pat_|AKIA|xox[abpr]-)[A-Za-z0-9_-]{10,}|\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*`)

// Text hides the credentials in a text. The number of lines stays the same.
func Text(text string) string {
	return credential.ReplaceAllStringFunc(text, func(found string) string {
		return Removed + strings.Repeat("\n", strings.Count(found, "\n"))
	})
}

const maxLine = 300 // characters

// LastLine returns the last line of a program's messages, for an error text. It
// hides credentials before it cuts the line, because a part of a key does not
// look like one.
func LastLine(messages string) string {
	messages = strings.TrimSpace(Text(messages))
	line := []rune(strings.TrimSpace(messages[strings.LastIndexByte(messages, '\n')+1:]))
	return string(line[:min(len(line), maxLine)])
}
