// Package redact hides credentials in text that others will read, such as logs
// and answers of a model.
package redact

import (
	"regexp"
	"strings"
)

// Removed stands in the place of a credential.
const Removed = "[removed]"

// credential matches the well-known kinds. The agent is told not to repeat any,
// and this catches the obvious ones.
var credential = regexp.MustCompile(privateKey + `|(?:\b|` + escape + `)(?:` + strings.Join(tokens, "|") + `)`)

// escape is a sign as code and JSON write it, such as \n. Its last letter would make
// the token after it look like a part of a longer word.
const escape = `\\(?:[abfnrtv0]|x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4})`

var escaped = regexp.MustCompile(`^` + escape)

// privateKey is a block of lines, which can be cut at its end.
const privateKey = `(?s:-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|$))`

// tokens has one line for each kind. Harmless names start in the same way, such
// as npm_config_cache, so the rest has to look like a token too.
var tokens = []string{
	`gh[pousr]_[A-Za-z0-9_-]{10,}(?:\.[A-Za-z0-9_-]+)*`, // GitHub; those of an app hold a JSON Web Token
	`github_pat_[A-Za-z0-9_-]{10,}`,
	`gl(?:pat|oas|dt|rtr?|cbt|jsrt|ptt|ft|imt|agent|wt|soat|ffct|hcat)-[A-Za-z0-9_-]{20,}(?:\.[A-Za-z0-9_-]+)*`, // GitLab
	`npm_[A-Za-z0-9]{36,}`,
	`pypi-[A-Za-z0-9_-]{50,}`,
	`dckr_[a-z]at_[A-Za-z0-9_-]{20,}`,                 // Docker Hub
	`sk-ant-[A-Za-z0-9_-]{10,}`,                       // Anthropic
	`sk-(?:proj|svcacct|admin|or)-[A-Za-z0-9_-]{32,}`, // OpenAI and OpenRouter
	`sk-[A-Za-z0-9]{32,}`,                             // OpenAI before, and others that use its form
	`llmgtwy_[A-Za-z0-9]{20,}`,                        // LLM Gateway
	`hf_[A-Za-z0-9]{30,}`,                             // Hugging Face
	`lsv2_[a-z]{2}_[A-Za-z0-9_]{20,}`,                 // LangSmith
	`AIza[A-Za-z0-9_-]{35,}`,                          // Google
	`AKIA[A-Za-z0-9_-]{10,}`,                          // AWS
	`ASIA[A-Z2-7]{16}\b`,                              // AWS, for a short time
	`do[opr]_v1_[a-f0-9]{64,}`,                        // DigitalOcean
	`[rs]k_live_[A-Za-z0-9_-]{10,}`,                   // Stripe
	`xox[abcdeprs]-[A-Za-z0-9_-]{10,}`,                // Slack
	`xapp-[0-9]-[A-Za-z0-9-]{20,}`,
	`eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*`, // any JSON Web Token
}

// Text hides the credentials in a text. The number of lines stays the same.
func Text(text string) string {
	return credential.ReplaceAllStringFunc(text, func(found string) string {
		return escaped.FindString(found) + Removed + strings.Repeat("\n", strings.Count(found, "\n"))
	})
}

// minKey is shorter than any real key. What people set for a server that needs
// none can be a normal word, such as "none".
const minKey = 8

// Key hides one key that is known, whatever it looks like, and all that Text
// hides. Spaces around the key are not part of it.
func Key(text, key string) string {
	if key = strings.TrimSpace(key); len(key) >= minKey {
		text = strings.ReplaceAll(text, key, Removed)
	}
	return Text(text)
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
