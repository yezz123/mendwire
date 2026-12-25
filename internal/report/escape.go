package report

import (
	"cmp"
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Names, summaries and answers come from outside. These functions make such a
// text safe to print or to place in Markdown.

// command matches what the runner of GitHub Actions takes for a command in the
// output of a step: "::name::" at the start of a line, and the older "##[name]"
// anywhere in it.
var command = regexp.MustCompile(`(?m)^(\s*:)(:)|(##)(\[)`)

// Printable makes outside text safe for a terminal and for the log of a
// workflow. It drops control and invisible formatting characters, and breaks up
// commands to the runner. It keeps the lines.
func Printable(text string) string {
	return command.ReplaceAllString(visible(text), "$1$3 $2$4")
}

// visible drops control and invisible formatting characters.
func visible(text string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n', r == '\t':
			return r
		case r == '\r': // programs that show their progress write over a line with it
			return ' '
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r), r == utf8.RuneError:
			return -1
		}
		return r
	}, text)
}

// Plain is Printable for a text that has to stay in one line.
func Plain(text string) string { return strings.Join(strings.Fields(Printable(text)), " ") }

// Shorten cuts a text to a number of characters, and shows that it did.
func Shorten(text string, limit int) string {
	if runes := []rune(text); len(runes) > limit {
		return string(runes[:limit-1]) + "…"
	}
	return text
}

// Count writes a number with its noun, such as "1 file" or "3 vulnerabilities".
func Count(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	if stem, ok := strings.CutSuffix(noun, "y"); ok && !strings.HasSuffix(stem, "a") && !strings.HasSuffix(stem, "e") { // not a day or a key
		noun = stem + "ie"
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// Some joins the first values, and counts the others.
func Some(values []string, most int) string {
	if more := len(values) - most; more > 0 {
		values = append(values[:most:most], fmt.Sprintf("and %d more", more))
	}
	return strings.Join(values, ", ")
}

var markdownEscapes = strings.NewReplacer(
	`\`, `\\`, "`", "\\`", "*", `\*`, "_", `\_`, "[", `\[`, "]", `\]`, "|", `\|`, "~", `\~`,
	"<", "&lt;", ">", "&gt;", "&", "&amp;",
	"@", "@\u200b", "#", "#\u200b", // a zero-width space stops mentions and issue links
)

// issue matches all forms in which GitHub finds the number of an issue: "#12",
// "GH-12" and the address. "Closes" in front of one closes the issue.
var issue = regexp.MustCompile(`(?i)(#|\bGH-|/(?:issues|pull)/)(\d)`)

// NamesIssue reports whether GitHub finds the number of an issue in a text.
func NamesIssue(text string) bool { return issue.MatchString(text) }

// Escape makes outside text safe to place in Markdown.
func Escape(text string) string {
	return issue.ReplaceAllString(markdownEscapes.Replace(Plain(text)), "$1\u200b$2")
}

// address matches the starts of the addresses that GitHub turns into links by itself.
var address = regexp.MustCompile(`(?i)(:)(//)|\b(www)(\.)`)

// EscapeLinks is Escape for a text that must not lead anywhere either, because nobody
// has checked where its author sends people.
func EscapeLinks(text string) string {
	return address.ReplaceAllString(Escape(text), "$1$3\u200b$2$4")
}

// skip matches the words in a commit message that stop workflows of GitHub.
var skip = regexp.MustCompile(`(?i)\[(skip ci|ci skip|no ci|skip actions|actions skip)\]`)

// Message makes outside text harmless in a commit message. GitHub can take the
// description of a pull request for one, and a code block protects nothing there:
// the output of a test could close an issue or stop the workflows.
func Message(text string) string {
	return issue.ReplaceAllString(skip.ReplaceAllString(text, "[\u200b$1]"), "$1\u200b$2")
}

// plainAddress matches an HTTPS address with only the characters of RFC 3986,
// and without parentheses, because one of them ends a Markdown link. It allows no
// user in front of the host: "https://github.com@a.test" looks like GitHub.
var plainAddress = regexp.MustCompile(`^https://[\w.:\[\]-]+([/?#][\w.~:/?#\[\]@!$&'*+,;=%-]*)?$`)

// Link renders a Markdown link, or only the text when the address is not a
// plain HTTPS URL.
func Link(text, url string) string {
	if !plainAddress.MatchString(url) {
		return Escape(text)
	}
	return "[" + Escape(text) + "](" + url + ")"
}

// Code renders text as inline code, which keeps versions and names literal.
func Code(text string) string {
	return "`" + strings.NewReplacer("`", "'", "|", "/").Replace(Plain(cmp.Or(text, "?"))) + "`"
}

// direction matches the characters that show a text in another order than it has.
// Code that a person reads must be the code that they copy.
var direction = regexp.MustCompile(`[\x{202A}-\x{202E}\x{2066}-\x{2069}]`)

// Block shows a text literally, with a fence longer than any inside.
func Block(language, text string) string {
	text = strings.Trim(direction.ReplaceAllString(strings.ToValidUTF8(text, ""), ""), "\n")
	fence := "```"
	for strings.Contains(text, fence) {
		fence += "`"
	}
	return fence + language + "\n" + text + "\n" + fence
}
