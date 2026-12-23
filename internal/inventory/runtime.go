package inventory

import (
	"regexp"
	"strings"

	"github.com/yezz123/mendwire/internal/model"
)

// toolNames maps the names version managers use to runtime names.
var toolNames = map[string]string{
	"node": "node", "nodejs": "node", "python": "python", "ruby": "ruby", "php": "php",
	"golang": "go", "go": "go", "java": "java",
}

var (
	// sameNumbers matches the name of a build that counts like the runtime itself.
	sameNumbers = regexp.MustCompile(`^(node|c?python|ruby|php|go|((adopt)?openjdk|corretto|liberica|microsoft|oracle|temurin)(64)?)[-@]?`)
	toolNumber  = regexp.MustCompile(`^v?\d[0-9A-Za-z.]*(-(alpha|beta|dev|ea|nightly|preview|rc)[0-9A-Za-z.]*)?`)
)

// toolVersion returns the version in a text such as 3.4.1 or ruby-3.4.1. There is
// none in an alias such as lts/iron, nor in jruby-9.4.5.0 or zulu-21.38.21, which
// have numbers of their own.
func toolVersion(text string) string {
	return toolNumber.FindString(sameNumbers.ReplaceAllString(text, ""))
}

// versionFile returns a parser for files such as .nvmrc that hold one version
// per line.
func versionFile(name string) parser {
	return func(file string, data []byte) ([]model.Component, error) {
		var components []model.Component
		for number, line := range strings.Split(string(data), "\n") {
			line, _, _ = strings.Cut(line, "#")
			if line = strings.TrimSpace(line); line != "" {
				components = append(components, runtime(name, toolVersion(line), file, number+1, 3))
			}
		}
		return components, nil
	}
}

// parseToolVersions reads .tool-versions, shared by asdf and mise. A line can
// list several versions of one tool.
func parseToolVersions(file string, data []byte) ([]model.Component, error) {
	var components []model.Component
	for number, line := range strings.Split(string(data), "\n") {
		line, _, _ = strings.Cut(line, "#")
		fields := strings.Fields(line)
		if len(fields) == 0 || toolNames[fields[0]] == "" {
			continue
		}
		for _, value := range fields[1:] {
			components = append(components, runtime(toolNames[fields[0]], toolVersion(value), file, number+1, 3))
		}
	}
	return components, nil
}
