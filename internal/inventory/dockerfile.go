package inventory

import (
	"bytes"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/goccy/go-yaml"
	"github.com/goccy/go-yaml/ast"

	"github.com/yezz123/mendwire/internal/model"
)

// image describes an official image whose tag names a release.
type image struct {
	runtime string
	// parts is how many numbers a full release has. PostgreSQL uses two.
	parts int
}

var images = map[string]image{
	"node":                        {"node", 3},
	"python":                      {"python", 3},
	"php":                         {"php", 3},
	"ruby":                        {"ruby", 3},
	"golang":                      {"go", 3},
	"eclipse-temurin":             {"java", 3},
	"nginx":                       {"nginx", 3},
	"nginxinc/nginx-unprivileged": {"nginx", 3},
	"httpd":                       {"apache", 3},
	"haproxy":                     {"haproxy", 3},
	"wordpress":                   {"wordpress", 3},
	"postgres":                    {"postgresql", 2},
	"mariadb":                     {"mariadb", 3},
	"mongo":                       {"mongodb", 3},
	"redis":                       {"redis", 3},
	"valkey/valkey":               {"valkey", 3},
	"memcached":                   {"memcached", 3},
	"rabbitmq":                    {"rabbitmq", 3},
	"grafana/grafana":             {"grafana", 3},
}

// versionVariables maps the variables that images and Dockerfiles use to pin a
// runtime. The official images also set them in the environment.
var versionVariables = map[string]string{
	"NODE_VERSION": "node", "PYTHON_VERSION": "python", "PHP_VERSION": "php", "RUBY_VERSION": "ruby",
	"GOLANG_VERSION": "go", "GO_VERSION": "go", "NGINX_VERSION": "nginx", "HTTPD_VERSION": "apache",
	"HAPROXY_VERSION": "haproxy", "REDIS_VERSION": "redis", "MONGO_VERSION": "mongodb",
}

var (
	// tagVersion matches a tag that starts with a version, which can be one
	// before a release, such as 8.4.0RC4, 3.15.0a3 or 8.2.0-rc0.
	tagVersion    = regexp.MustCompile(`(?i)^v?(\d+(?:\.\d+)*(?:-?(?:rc|preview|beta|alpha)\.?\d+|[ab]\d+)?)(?:[-_].*)?$`)
	fromFlag      = regexp.MustCompile(`--from=(\S+)`)
	mountFromFlag = regexp.MustCompile(`--mount=\S*\bfrom=([^,\s]+)`)
	// variable matches a variable, or the text up to the next one.
	variable = regexp.MustCompile(`\$\{([A-Za-z_]\w*)(?::?-((?:[^{}]|\$\{[^{}]*\})*))?\}|\$([A-Za-z_]\w*)|[^$]+|\$`)
	// backtickEscapes matches the directive that lets a line go on after a
	// backtick. Only other directives can stand above it.
	backtickEscapes = regexp.MustCompile("(?i)^(?:[ \t]*#[ \t]*(?:syntax|check)[ \t]*=.*\n)*[ \t]*#[ \t]*escape[ \t]*=[ \t]*`[ \t\r]*\n")
	// shellWord matches a word the way a shell reads it: quotes hold it together.
	shellWord = regexp.MustCompile(`(?s)(?:[^\s"'\\]|\\(?:.|$)|"(?:[^"\\]|\\.)*"|'[^']*')+`)
	// heredocWord matches the start of a heredoc, such as <<EOF or 3<<-"EOF".
	heredocWord = regexp.MustCompile(`^\d*<<(-?)([^<]*)$`)
	quotes      = strings.NewReplacer(`"`, "", `'`, "", `\`, "")

	registryPaths = []string{
		"docker.io/library/", "index.docker.io/library/", "registry.docker.com/library/", "docker.io/", "library/",
		"public.ecr.aws/docker/library/", "mirror.gcr.io/library/", "mirror.gcr.io/",
	}
)

// ImageName strips the registry from references to Docker Hub and its mirrors,
// so docker.io/library/node and node are the same image.
func ImageName(repository string) string {
	for _, prefix := range registryPaths {
		if name, ok := strings.CutPrefix(repository, prefix); ok {
			return name
		}
	}
	return repository
}

// OfficialImage returns the Docker Hub image a runtime is published in, or ""
// when Mendwire does not know one.
func OfficialImage(runtime string) string {
	for _, name := range slices.Sorted(maps.Keys(images)) {
		if images[name].runtime == runtime {
			return name
		}
	}
	return ""
}

// Runtime returns the runtime that an image has a release of, or "" when
// Mendwire does not know the image.
func Runtime(repository string) string { return images[ImageName(repository)].runtime }

// SplitImage separates a reference such as node:26-alpine@sha256:… into its
// repository, tag and digest.
func SplitImage(reference string) (repository, tag, digest string) {
	reference, digest, _ = strings.Cut(reference, "@")
	if i := strings.LastIndex(reference, ":"); i > strings.LastIndex(reference, "/") {
		return reference[:i], reference[i+1:], digest
	}
	return reference, "", digest
}

// imageComponent reads the runtime release out of an image reference.
func imageComponent(reference, file string, line int) (model.Component, bool) {
	repository, tag, _ := SplitImage(reference)
	known, ok := images[ImageName(repository)]
	if !ok {
		return model.Component{}, false
	}
	value := ""
	if match := tagVersion.FindStringSubmatch(tag); match != nil {
		value = match[1]
	}
	return runtime(known.runtime, value, file, line, known.parts), true
}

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
	components []model.Component
}

func parseDockerfile(file string, data []byte) ([]model.Component, error) {
	d := dockerfile{path: file, arguments: map[string]expanded{}, stages: map[string]bool{}}
	d.variables = d.arguments
	for _, step := range dockerInstructions(string(data)) {
		switch step.name {
		case "ARG", "ENV":
			d.addVariables(step)
		case "FROM":
			if err := d.addStage(step); err != nil {
				return nil, err
			}
		case "COPY", "ADD":
			d.addImages(step, fromFlag)
		case "RUN":
			d.addImages(step, mountFromFlag)
		}
	}
	return d.components, nil
}

// addVariables remembers the variables of an ARG or ENV, and adds the runtimes
// that they pin.
func (d *dockerfile) addVariables(step instruction) {
	for _, set := range step.assignments() {
		value, known := d.arguments[set.name] // a stage takes over the default
		if set.hasValue {
			value, known = expand(set.value, step.line, d.variables), true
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
	image := expand(quotes.Replace(reference), line, d.arguments)
	if d.stages[strings.ToLower(image.text)] {
		return
	}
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
}

type part struct {
	text string
	line int
}

// maxExpanded limits a text with its variables filled in. No image has a longer
// name, and variables that repeat each other would fill the memory.
const maxExpanded = 1 << 10

// expand fills in the variables that a text names.
func expand(text string, line int, variables map[string]expanded) expanded {
	if len(text) > maxExpanded {
		return expanded{}
	}
	var result expanded
	for _, match := range variable.FindAllStringSubmatch(text, -1) {
		parts := []part{{match[0], line}}
		if name := match[1] + match[3]; name != "" {
			parts = variables[name].parts
		}
		if len(parts) == 0 {
			parts = expand(match[2], line, variables).parts // the inline default, or nothing
		}
		for _, part := range parts {
			result.text += part.text
			result.parts = append(result.parts, part)
		}
		if len(result.text) > maxExpanded {
			return expanded{}
		}
	}
	return result
}

// composeImage is the image of a service, and the line that names it.
type composeImage struct {
	reference string
	line      int
}

// UnmarshalYAML implements yaml.NodeUnmarshaler.
func (i *composeImage) UnmarshalYAML(node ast.Node) error {
	i.line = node.GetToken().Position.Line
	return yaml.NodeToValue(node, &i.reference)
}

func parseCompose(file string, data []byte) ([]model.Component, error) {
	data = bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n")) // the YAML package counts a comment before \r\n as two lines
	var compose struct {
		Services map[string]struct {
			Image composeImage `yaml:"image"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(data, &compose); err != nil {
		return nil, fmt.Errorf("invalid YAML: %w", err)
	}
	var components []model.Component
	for _, service := range compose.Services {
		reference := expand(service.Image.reference, service.Image.line, nil)
		if component, ok := imageComponent(reference.text, file, service.Image.line); ok {
			components = append(components, component)
		}
	}
	return components, nil
}
