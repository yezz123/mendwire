package leak

import (
	"bytes"
	"errors"
	"regexp"
	"slices"
	"strings"
)

// language says how to find the strings of a language, and how its code reads a
// variable.
type language struct {
	reads string
	// stops says that the code fails when the variable is missing.
	stops bool
	// comment starts a comment that ends with the line. blocks is for the others.
	comment string
	blocks  bool // /* */
	triple  bool // """ and, in Python, '''
	scripts bool // templates, regular expressions and JSX
	// odd matches what these simple rules would read wrongly.
	odd *regexp.Regexp
}

var (
	javaScript = &language{reads: "process.env.%s", comment: "//", blocks: true, scripts: true}
	python     = &language{reads: `os.environ["%s"]`, stops: true, comment: "#", triple: true}
	golang     = &language{reads: `os.Getenv("%s")`}
	java       = &language{reads: `System.getenv("%s")`, comment: "//", blocks: true, triple: true}
	ruby       = &language{
		reads: `ENV.fetch("%s")`, stops: true, comment: "#",
		odd: regexp.MustCompile("<<[~-]?[\"'`]?[A-Za-z_]|(?m:^(?:=begin|__END__))"), // a text over several lines
	}
)

var languages = map[string]*language{
	".js": javaScript, ".mjs": javaScript, ".cjs": javaScript, ".jsx": javaScript,
	".ts": javaScript, ".mts": javaScript, ".cts": javaScript, ".tsx": javaScript,
	".py": python, ".go": golang, ".java": java, ".rb": ruby,
}

type kind int

const (
	word kind = iota
	mark      // one character
	quoted
)

type piece struct {
	kind       kind
	start, end int
	// plain is a string in one line, without escapes or other code in it.
	plain bool
}

// lexer splits code into pieces and leaves out comments. When it reads something
// wrongly, such as an apostrophe in the text of JSX, it is right again after the
// line.
type lexer struct {
	*language
	code   []byte
	at     int
	pieces []piece
}

func (l *lexer) rest() []byte { return l.code[l.at:] }

func (l *lexer) add(kind kind, end int, plain bool) {
	l.pieces = append(l.pieces, piece{kind, l.at, end, plain})
	l.at = end
}

// after returns the place behind the next occurrence of a text, or the end.
func (l *lexer) after(text string, from int) int {
	if next := bytes.Index(l.code[from:], []byte(text)); next >= 0 {
		return from + next + len(text)
	}
	return len(l.code)
}

// run reads to the end, or to the bracket that closes the code in a template.
func (l *lexer) run(inTemplate bool) {
	depth := 0
	for l.at < len(l.code) {
		c := l.code[l.at]
		switch {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			l.at++
		case bytes.HasPrefix(l.rest(), []byte(l.comment)):
			l.at = l.after("\n", l.at)
		case l.blocks && bytes.HasPrefix(l.rest(), []byte("/*")):
			l.at = l.after("*/", l.at+2)
		case l.triple && (bytes.HasPrefix(l.rest(), []byte(`"""`)) || l.language == python && bytes.HasPrefix(l.rest(), []byte("'''"))):
			l.long(string(l.code[l.at : l.at+3]))
		case c == '"' || c == '\'':
			l.short(c)
		case l.scripts && c == '`':
			l.template()
		case l.scripts && c == '/' && l.startsPattern():
			l.pattern()
		case isWord(c):
			end := l.at
			for end < len(l.code) && isWord(l.code[end]) {
				end++
			}
			l.add(word, end, false)
		default:
			if inTemplate && c == '}' && depth == 0 {
				return
			}
			switch c {
			case '{':
				depth++
			case '}':
				depth--
			}
			l.add(mark, l.at+1, false)
		}
	}
}

func isWord(c byte) bool {
	return c == '_' || c == '$' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}

// short reads a string that ends in its line. A quote without a partner is only a
// character.
func (l *lexer) short(quote byte) {
	plain := true
	for i := l.at + 1; i < len(l.code) && l.code[i] != '\n'; i++ {
		switch l.code[i] {
		case '\\':
			plain = false
			i++
		case quote:
			text := l.code[l.at+1 : i]
			l.add(quoted, i+1, plain && (l.language != ruby || !bytes.Contains(text, []byte("#{"))))
			return
		}
	}
	l.add(mark, l.at+1, false)
}

// long reads a string with three quotes.
func (l *lexer) long(quotes string) {
	i := l.at + 3
	for i < len(l.code) && !bytes.HasPrefix(l.code[i:], []byte(quotes)) {
		if l.code[i] == '\\' {
			i++
		}
		i++
	}
	l.add(quoted, min(i+3, len(l.code)), false)
}

// template reads a string in backticks, and the code in it.
func (l *lexer) template() {
	index, start, plain := len(l.pieces), l.at, true
	l.pieces = append(l.pieces, piece{kind: quoted, start: start})
	for l.at++; l.at < len(l.code) && l.code[l.at] != '`'; {
		switch {
		case l.code[l.at] == '\\':
			plain = false
			l.at += 2
		case bytes.HasPrefix(l.rest(), []byte("${")):
			plain = false
			l.at += 2
			l.run(true)
			l.at++
		default:
			plain = plain && l.code[l.at] != '\n'
			l.at++
		}
	}
	closed := l.at < len(l.code)
	l.at = min(l.at+1, len(l.code))
	l.pieces[index].end, l.pieces[index].plain = l.at, plain && closed
}

// beforePattern lists the words behind which a slash starts a regular expression.
var beforePattern = []string{"return", "typeof", "case", "in", "of", "delete", "void", "throw", "else", "do", "await", "yield"}

func (l *lexer) startsPattern() bool {
	if len(l.pieces) == 0 {
		return true
	}
	switch last := l.pieces[len(l.pieces)-1]; last.kind {
	case mark:
		return bytes.IndexByte([]byte("(,=:[!&|?{};+-*%~^>"), l.code[last.start]) >= 0
	case word:
		return slices.Contains(beforePattern, string(l.code[last.start:last.end]))
	default:
		return false
	}
}

// pattern reads a regular expression. A slash without a partner is only a
// character.
func (l *lexer) pattern() {
	inClass := false
	for i := l.at + 1; i < len(l.code) && l.code[i] != '\n'; i++ {
		switch c := l.code[i]; {
		case c == '\\':
			i++
		case c == '[':
			inClass = true
		case c == ']':
			inClass = false
		case c == '/' && !inClass:
			l.add(quoted, i+1, false)
			return
		}
	}
	l.add(mark, l.at+1, false)
}

func (l *language) pieces(content []byte) []piece {
	lexer := &lexer{language: l, code: content}
	lexer.run(false)
	return lexer.pieces
}

func (l *language) literals(content []byte) ([]literal, error) {
	if l.odd != nil && l.odd.Match(content) {
		return nil, errors.New("the file holds a longer text, which these rules cannot tell from code")
	}
	pieces := l.pieces(content)
	var found []literal
	for i, t := range pieces {
		if t.kind == quoted {
			found = append(found, literal{t.start, t.end, l.refuse(content, pieces, i)})
		}
	}
	return found, nil
}

// What can stand around a value, on the same line.
var (
	beforeValue = []string{"=", "(", ",", "[", ":", "+", "|", "&", "?", "return"}
	afterValue  = []string{",", ")", "]", ";", "}", "+", "."}
)

// refuse says why the string at an index cannot become a variable, from what is
// around it. It only allows what is a value for sure.
func (l *language) refuse(content []byte, pieces []piece, index int) string {
	const notValue = "the string is not a simple value, such as in an assignment or in a call"
	text := func(i int) string {
		if i < 0 || i >= len(pieces) {
			return ""
		}
		return string(content[pieces[i].start:pieces[i].end])
	}
	this := pieces[index]
	if !this.plain {
		return "the string has more in it than plain text"
	}
	before := text(index - 1)
	if before == "" || pieces[index-1].kind == quoted {
		return notValue
	}
	arrow := before == ">" && text(index-2) == "=" && pieces[index-2].end == pieces[index-1].start
	if !arrow && !slices.Contains(beforeValue, before) {
		return notValue
	}
	if index+1 < len(pieces) {
		next := pieces[index+1]
		sameLine := !bytes.Contains(content[this.end:next.start], []byte("\n"))
		if next.kind == quoted || sameLine && !slices.Contains(afterValue, text(index+1)) {
			return notValue
		}
	}
	first, start := index, bytes.LastIndexByte(content[:this.start], '\n')+1 // of the line
	for first > 0 && pieces[first-1].start >= start {
		first--
	}
	line := pieces[first:index]
	switch l {
	case javaScript:
		// Formatters put spaces around "=" in code, and none in the attributes of
		// JSX, where a variable would need brackets.
		if before == "=" && pieces[index-1].end == this.start {
			return notValue
		}
		for i := range line {
			name := text(first + i)
			if (name == "type" || name == "enum" || name == "declare" || name == "import") && first+i+1 < index && pieces[first+i+1].kind == word {
				return "the string is part of a type or an import"
			}
		}
	case java:
		if slices.ContainsFunc(line, func(t piece) bool { return content[t.start] == '@' }) {
			return "an annotation can only hold constants"
		}
	}
	return ""
}

// reader returns how the code of a file reads a variable.
func reader(file string, content []byte) (string, error) {
	switch language := languageOf(file); language {
	case nil:
		_, err := literals(file, content)
		return "", err
	case golang:
		name, err := goPackage(content)
		return name + strings.TrimPrefix(golang.reads, "os"), err
	default:
		return language.reads, nil
	}
}

// hasOS matches a line of Python that imports os under its own name.
var hasOS = regexp.MustCompile(`^import[ \t]+(?:[\w.]+(?:[ \t]+as[ \t]+\w+)?[ \t]*,[ \t]*)*os(?:\.\w+)*[ \t]*(?:[,;#\r\n]|$)`)

// pythonImport makes sure that a file imports os: below its first text and what it
// takes from __future__, and above everything else.
func pythonImport(content []byte) ([]byte, error) {
	pieces := python.pieces(content)
	name := func(i int) string {
		if i >= len(pieces) {
			return ""
		}
		return string(content[pieces[i].start:pieces[i].end])
	}
	startsLine := func(i int) bool {
		return i < len(pieces) && (pieces[i].start == 0 || content[pieces[i].start-1] == '\n')
	}
	for i := range pieces {
		if name(i) == "import" && startsLine(i) && hasOS.Match(content[pieces[i].start:]) {
			return content, nil
		}
	}
	first := 0
	if len(pieces) > 0 && pieces[0].kind == quoted {
		first++
	}
	for name(first) == "from" && name(first+1) == "__future__" {
		_, end := bounds(content[pieces[first].start:], 1)
		end += pieces[first].start
		for first < len(pieces) && pieces[first].start < end {
			if name(first) == "(" {
				for first < len(pieces) && name(first) != ")" {
					first++
				}
			}
			first++
		}
	}
	if !startsLine(first) {
		return nil, errors.New("there is no clear place for the import of os")
	}
	newline := "\n"
	if bytes.Contains(content, []byte("\r\n")) {
		newline = "\r\n"
	}
	added := "import os" + newline
	if name(first) != "import" && name(first) != "from" {
		added += newline
	}
	return slices.Insert(slices.Clone(content), pieces[first].start, []byte(added)...), nil
}
