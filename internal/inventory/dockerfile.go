package inventory

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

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
	tagVersion    = regexp.MustCompile(`^v?(\d+(?:\.\d+)*(?:(?:rc|beta|alpha)\d+)?)(?:[-_].*)?$`)
	variable      = regexp.MustCompile(`\$(?:\{([A-Za-z_][A-Za-z0-9_]*)(?::?-([^}]*))?\}|([A-Za-z_][A-Za-z0-9_]*))`)
	heredoc       = regexp.MustCompile(`<<-?\s*["']?([A-Za-z_][A-Za-z0-9_]*)["']?`)
	fromFlag      = regexp.MustCompile(`--from=(\S+)`)
	mountFromFlag = regexp.MustCompile(`--mount=\S*\bfrom=([^,\s]+)`)
	registryPaths = []string{
		"docker.io/library/", "index.docker.io/library/", "docker.io/", "library/",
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

// argument is an ARG default, remembered so that a version taken from it points
// at the line to edit.
type argument struct {
	value string
	line  int
}

func parseDockerfile(file string, data []byte) ([]model.Component, error) {
	var components []model.Component
	global := map[string]argument{} // ARGs before the first FROM
	stages := map[string]bool{}
	started := false

	add := func(reference string, line int) {
		expanded, used := expand(reference, global)
		if stages[strings.ToLower(expanded)] || expanded == "scratch" {
			return
		}
		component, ok := imageComponent(expanded, file, line)
		if !ok {
			return
		}
		if component.Version != "" && !strings.Contains(reference, component.Version) {
			for _, source := range used {
				if strings.Contains(source.value, component.Version) {
					component.Line = source.line
				}
			}
		}
		components = append(components, component)
	}

	for _, step := range dockerInstructions(string(data)) {
		switch step.name {
		case "ARG", "ENV":
			for name, value := range assignments(step.args) {
				if step.name == "ARG" && !started {
					global[name] = argument{value, step.line}
					continue
				}
				known, ok := versionVariables[name]
				if ok && tagVersion.MatchString(value) {
					components = append(components, runtime(known, value, file, step.line, 3))
				}
			}
		case "FROM":
			started = true
			fields := strings.Fields(step.args)
			for len(fields) > 0 && strings.HasPrefix(fields[0], "--") {
				fields = fields[1:]
			}
			if len(fields) == 0 {
				return nil, fmt.Errorf("line %d: FROM names no image", step.line)
			}
			add(fields[0], step.line)
			if len(fields) >= 3 && strings.EqualFold(fields[1], "AS") {
				stages[strings.ToLower(fields[2])] = true
			}
		case "COPY", "ADD":
			for _, match := range fromFlag.FindAllStringSubmatch(step.args, -1) {
				add(match[1], step.line)
			}
		case "RUN":
			for _, match := range mountFromFlag.FindAllStringSubmatch(step.args, -1) {
				add(match[1], step.line)
			}
		}
	}
	return components, nil
}

// dockerInstructions splits a Dockerfile, joining continued lines and leaving
// out comments and heredoc bodies.
func dockerInstructions(text string) []instruction {
	var steps []instruction
	var current strings.Builder
	start, terminator := 0, ""
	for number, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, " \t\r")
		if terminator != "" {
			if strings.TrimSpace(line) == terminator {
				terminator = ""
			}
			continue
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || trimmed[0] == '#' {
			continue
		}
		if current.Len() == 0 {
			start = number + 1
		}
		if body, continued := strings.CutSuffix(trimmed, `\`); continued {
			current.WriteString(body + " ")
			continue
		}
		current.WriteString(trimmed)
		name, args, _ := strings.Cut(current.String(), " ")
		step := instruction{name: strings.ToUpper(name), args: strings.TrimSpace(args), line: start}
		if match := heredoc.FindStringSubmatch(step.args); match != nil && (step.name == "RUN" || step.name == "COPY") {
			terminator = match[1]
		}
		steps = append(steps, step)
		current.Reset()
	}
	return steps
}

// assignments reads NAME=value pairs, and the older "NAME value" form.
func assignments(args string) map[string]string {
	values := map[string]string{}
	if !strings.Contains(args, "=") {
		if name, value, found := strings.Cut(args, " "); found {
			values[name] = strings.Trim(strings.TrimSpace(value), `"'`)
		}
		return values
	}
	for field := range strings.FieldsSeq(args) {
		if name, value, found := strings.Cut(field, "="); found {
			values[name] = strings.Trim(value, `"'`)
		}
	}
	return values
}

// expand substitutes build arguments and returns the ones it used.
func expand(text string, arguments map[string]argument) (expanded string, used []argument) {
	expanded = variable.ReplaceAllStringFunc(text, func(reference string) string {
		match := variable.FindStringSubmatch(reference)
		if known, ok := arguments[match[1]+match[3]]; ok && known.value != "" {
			used = append(used, known)
			return known.value
		}
		return match[2] // the inline default, or nothing
	})
	return strings.Trim(expanded, `"'`), used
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
		reference, _ := expand(service.Image.reference, nil)
		if component, ok := imageComponent(reference, file, service.Image.line); ok {
			components = append(components, component)
		}
	}
	return components, nil
}
