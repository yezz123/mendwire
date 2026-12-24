package inventory

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/yezz123/mendwire/internal/model"
)

var (
	fromFlag      = regexp.MustCompile(`--from=(\S+)`)
	mountFromFlag = regexp.MustCompile(`--mount=\S*\bfrom=([^,\s]+)`)
	// variable matches a variable, or the text up to the next one. A variable can
	// have a default, ${A:-b}, or a message for when it is not set, ${A:?b}. In
	// other forms something else stands there, as in ${A:+b} and ${A#b}. A "${" that
	// is left holds more variables inside each other than the pattern knows.
	variable = regexp.MustCompile(`\$\{([A-Za-z_]\w*)(?::?-((?:[^{}]|\$\{[^{}]*\})*)|:?\?(?:[^{}]|\$\{[^{}]*\})*|(\W(?:[^{}]|\$\{[^{}]*\})*))?\}|\$([A-Za-z_]\w*)|[^$]+|\$\{?`)
	// backtickEscapes matches the directive that lets a line go on after a
	// backtick. Only other directives can stand above it, and each has a value.
	backtickEscapes = regexp.MustCompile("(?i)^(?:[ \t]*#[ \t]*(?:syntax|check)[ \t]*=[^\r\n].*\n)*[ \t]*#[ \t]*escape[ \t]*=[ \t]*`[ \t\r]*\n")
	// shellWord matches a word the way a shell reads it: quotes hold it together.
	shellWord = regexp.MustCompile(`(?s)(?:[^\s"'\\]|\\(?:.|$)|"(?:[^"\\]|\\.)*"|'[^']*')+`)
	// heredocWord matches the start of a heredoc, such as <<EOF or 3<<-"EOF".
	heredocWord = regexp.MustCompile(`^\d*<<(-?)([^<]*)$`)
	quotes      = strings.NewReplacer(`"`, "", `'`, "", `\`, "")
)

// instruction is one Dockerfile instruction with its continuation lines joined.
type instruction struct {
	name, args string
	line       int
}

// newInstruction splits the text of an instruction. ONBUILD only says when the
// instruction behind it runs, so that one counts.
func newInstruction(text string, line int) instruction {
	name, args := cutSpace(text)
	if strings.EqualFold(name, "ONBUILD") {
		name, args = cutSpace(args)
	}
	return instruction{name: strings.ToUpper(name), args: args, line: line}
}

// cutSpace cuts the text at its first white space.
func cutSpace(text string) (before, after string) {
	text = strings.TrimSpace(text)
	if at := strings.IndexFunc(text, unicode.IsSpace); at >= 0 {
		return text[:at], strings.TrimSpace(text[at:])
	}
	return text, ""
}

// assignment is one variable of an ARG or ENV. An ARG can come without a value.
type assignment struct {
	name, value string
	hasValue    bool
}

// assignments lists the variables of an ARG or ENV. ENV has an older form,
// "NAME value", where the value is the rest of the line.
func (i instruction) assignments() []assignment {
	if name, value := cutSpace(i.args); i.name == "ENV" && !strings.Contains(name, "=") {
		return []assignment{{name, quotes.Replace(value), true}}
	}
	var found []assignment
	for _, word := range shellWord.FindAllString(i.args, -1) {
		name, value, hasValue := strings.Cut(word, "=")
		found = append(found, assignment{name, quotes.Replace(value), hasValue})
	}
	return found
}

// heredocs lists the heredocs that start in an instruction. As in Docker, only a
// whole word starts one, so "<<<" does not, and neither does "<<" inside quotes.
func (i instruction) heredocs() []heredoc {
	if i.name != "RUN" && i.name != "COPY" && i.name != "ADD" || !strings.Contains(i.args, "<<") {
		return nil
	}
	if strings.TrimSpace(shellWord.ReplaceAllString(i.args, "")) != "" {
		return nil // a quote has no end, and Docker gives up
	}
	var found []heredoc
	words := shellWord.FindAllString(i.args, -1)
	for n := 0; n < len(words); n++ {
		match := heredocWord.FindStringSubmatch(words[n])
		if match == nil {
			continue
		}
		dash, name := match[1], match[2]
		if dash == "" && name == "" && n+1 < len(words) {
			n++ // "<< EOF" is the same as "<<EOF"
			name = words[n]
		}
		if name = quotes.Replace(name); name != "" && !strings.Contains(name, "<") {
			found = append(found, heredoc{name: name, tabs: dash != ""})
		}
	}
	return found
}

// heredocLines counts the lines below an instruction that are the text of its
// heredocs. It returns false when one of them has no end.
func (i instruction) heredocLines(below []string) (count int, ok bool) {
	for _, heredoc := range i.heredocs() {
		end := slices.IndexFunc(below[count:], heredoc.endsWith)
		if end < 0 {
			return count, false
		}
		count += end + 1
	}
	return count, true
}

// heredoc is text that ends with a line that holds only its name.
type heredoc struct {
	name string
	// tabs says that the last line can start with tabs, as after "<<-".
	tabs bool
}

func (h heredoc) endsWith(line string) bool {
	if h.tabs {
		line = strings.TrimLeft(line, "\t")
	}
	return strings.TrimRight(line, "\r") == h.name
}

// dockerfile collects the components of a Dockerfile while it is read.
type dockerfile struct {
	path string
	// arguments are the ARGs before the first FROM, which a FROM can use.
	arguments map[string]expanded
	// variables are the ones of the stage that is read. Up to the first FROM,
	// they are the arguments.
	variables map[string]expanded
	// stages are the names of the stages so far, in lower case.
	stages map[string]bool
	// started says that the first FROM came.
	started    bool
	images     []expanded
	components []model.Component
	// filledIn counts the text that expand made so far.
	filledIn int
}

func parseDockerfile(file string, data []byte) ([]model.Component, error) {
	d, err := readDockerfile(file, data)
	return d.components, err
}

func readDockerfile(file string, data []byte) (dockerfile, error) {
	d := dockerfile{path: file, arguments: map[string]expanded{}, stages: map[string]bool{}}
	d.variables = d.arguments
	for _, step := range dockerInstructions(string(data)) {
		switch step.name {
		case "ARG", "ENV":
			d.addVariables(step)
		case "FROM":
			if err := d.addStage(step); err != nil {
				return dockerfile{}, err
			}
		case "COPY", "ADD":
			d.addImages(step, fromFlag)
		case "RUN":
			d.addImages(step, mountFromFlag)
		}
		if d.filledIn > maxFilledIn {
			return dockerfile{}, errRepeats
		}
	}
	return d, nil
}

// expand fills in the variables that a text names, up to the limit of the file.
func (d *dockerfile) expand(text string, line int, variables map[string]expanded) expanded {
	if d.filledIn > maxFilledIn {
		return expanded{open: true}
	}
	result := expand(text, line, variables)
	d.filledIn += len(result.text)
	return result
}

// addVariables remembers the variables of an ARG or ENV, and adds the runtimes
// that they pin.
func (d *dockerfile) addVariables(step instruction) {
	for _, set := range step.assignments() {
		value, known := d.arguments[set.name] // a stage takes over the default
		if set.hasValue {
			value, known = d.expand(set.value, step.line, d.variables), true
		}
		if !known {
			continue
		}
		d.variables[set.name] = value
		if step.name == "ARG" && !d.started {
			continue // it pins nothing before a stage uses it
		}
		name, known := versionVariables[set.name]
		if match := tagVersion.FindStringSubmatch(value.text); known && match != nil {
			d.add(runtime(name, match[1], d.path, step.line, 3), value) // without a variant such as "-alpine"
		}
	}
}

// addStage adds the image that a stage starts from, and remembers the name of
// the stage.
func (d *dockerfile) addStage(step instruction) error {
	d.started = true
	d.variables = map[string]expanded{}
	fields := strings.Fields(step.args)
	for len(fields) > 0 && strings.HasPrefix(fields[0], "--") {
		fields = fields[1:]
	}
	if len(fields) == 0 {
		return fmt.Errorf("line %d: FROM names no image", step.line)
	}
	d.addImage(fields[0], step.line)
	if len(fields) >= 3 && strings.EqualFold(fields[1], "AS") {
		d.stages[strings.ToLower(fields[2])] = true
	}
	return nil
}

// addImages adds the images that a flag of an instruction names.
func (d *dockerfile) addImages(step instruction, flag *regexp.Regexp) {
	for _, match := range flag.FindAllStringSubmatch(step.args, -1) {
		d.addImage(match[1], step.line)
	}
}

// addImage adds the runtime in an image. The reference can also name a stage.
func (d *dockerfile) addImage(reference string, line int) {
	image := d.expand(quotes.Replace(reference), line, d.arguments)
	if d.stages[strings.ToLower(image.text)] {
		return
	}
	d.images = append(d.images, image)
	if component, ok := imageComponent(image.text, d.path, line); ok {
		d.add(component, image)
	}
}

// add adds a component whose version comes from a text. The version can be
// written in a variable, and then that is the line to edit.
func (d *dockerfile) add(component model.Component, from expanded) {
	written := slices.IndexFunc(from.parts, func(p part) bool { return strings.Contains(p.text, component.Version) })
	if component.Version != "" && written >= 0 {
		component.Line = from.parts[written].line
	}
	d.components = append(d.components, component)
}

// dockerInstructions splits a Dockerfile, joining continued lines and leaving
// out comments and the text of heredocs.
func dockerInstructions(text string) []instruction {
	escape := `\`
	if backtickEscapes.MatchString(text) {
		escape = "`"
	}
	lines := strings.Split(text, "\n")
	var steps []instruction
	var current strings.Builder
	start, heredocs := 0, true
	for number := 0; number < len(lines); number++ {
		line := strings.TrimRight(lines[number], " \t\r")
		if words := strings.TrimSpace(line); words == "" || words[0] == '#' {
			continue
		}
		if current.Len() == 0 {
			start = number + 1
		}
		if body, continued := strings.CutSuffix(line, escape); continued && !strings.HasSuffix(body, escape) {
			current.WriteString(body)
			continue
		}
		current.WriteString(line)
		step := newInstruction(current.String(), start)
		steps = append(steps, step)
		current.Reset()
		if heredocs {
			// Docker refuses a heredoc without an end. From there on, every line
			// is read as an instruction, so that no image is lost.
			var skipped int
			skipped, heredocs = step.heredocLines(lines[number+1:])
			number += skipped
		}
	}
	if current.Len() > 0 { // the last line promises another one
		steps = append(steps, newInstruction(current.String(), start))
	}
	return steps
}

// expanded is a text with its variables filled in. Every part knows the line
// that it is written on.
type expanded struct {
	text  string
	parts []part
	// open says that only the build knows the whole text, because a variable in it
	// has no value here, or is changed.
	open bool
	// known is where the part of the text begins that has no such variable. For
	// "$REGISTRY/node:20" it is 0, because the text is only "/node:20".
	known int
}

type part struct {
	text string
	line int
}

// Variables that repeat each other could fill the memory.
const (
	maxExpanded = 1 << 10 // of one text. No image has a longer name.
	maxFilledIn = 8 << 20 // of all the texts in a file
)

var errRepeats = errors.New("its variables repeat too much text to read it safely")

// expand fills in the variables that a text names.
func expand(text string, line int, variables map[string]expanded) expanded {
	if len(text) > maxExpanded {
		return expanded{open: true}
	}
	var result expanded
	var whole strings.Builder
	for _, match := range variable.FindAllStringSubmatch(text, -1) {
		if match[0] == "${" {
			result.open, result.known = true, whole.Len()
			break
		}
		value := expandOne(match, line, variables)
		if value.open {
			result.open, result.known = true, whole.Len()+value.known
		}
		whole.WriteString(value.text)
		if whole.Len() > maxExpanded {
			return expanded{open: true}
		}
		result.parts = append(result.parts, value.parts...)
	}
	result.text = whole.String()
	return result
}

// changedValue stands for a value that the build changes, as in ${TAG%-*}. No image
// that Mendwire knows has it in its name, and in a tag it can follow a version.
const changedValue = "_"

// expandOne returns what a match of variable stands for.
func expandOne(match []string, line int, variables map[string]expanded) expanded {
	name, inline, change := match[1]+match[4], match[2], match[3]
	if name == "" {
		return expanded{text: match[0], parts: []part{{match[0], line}}}
	}
	value, known := variables[name]
	value.open = value.open || !known
	word, isSwitch := strings.CutPrefix(change, ":+")
	switch {
	case isSwitch && value.text != "":
		return expand(word, line, variables)
	case isSwitch:
		return expanded{open: value.open}
	case change == "%/": // the usual one, behind a registry
		value.text = strings.TrimSuffix(value.text, "/")
	case change != "" && value.text != "":
		return expanded{text: changedValue, parts: []part{{changedValue, line}}, open: true, known: len(changedValue)}
	case inline != "" && len(value.parts) == 0:
		return expand(inline, line, variables)
	}
	return value
}
