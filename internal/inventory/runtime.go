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

var toolVersion = regexp.MustCompile(`\d+(\.\d+)*[0-9A-Za-z.]*`)

// versionFile returns a parser for files such as .nvmrc that hold one version
// per line.
func versionFile(name string) parser {
	return func(file string, data []byte) ([]model.Component, error) {
		var components []model.Component
		for number, line := range strings.Split(string(data), "\n") {
			line, _, _ = strings.Cut(line, "#")
			if value := toolVersion.FindString(line); value != "" {
				components = append(components, runtime(name, value, file, number+1, 3))
			}
		}
		return components, nil
	}
}

// parseToolVersions reads .tool-versions, shared by asdf and mise.
func parseToolVersions(file string, data []byte) ([]model.Component, error) {
	var components []model.Component
	for number, line := range strings.Split(string(data), "\n") {
		line, _, _ = strings.Cut(line, "#")
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		name, known := toolNames[fields[0]]
		if value := toolVersion.FindString(fields[1]); known && value != "" {
			components = append(components, runtime(name, value, file, number+1, 3))
		}
	}
	return components, nil
}
