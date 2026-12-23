package inventory

import (
	"regexp"
	"strings"

	"github.com/yezz123/mendwire/internal/model"
)

var gemLine = regexp.MustCompile(`^ {4}([A-Za-z0-9._-]+) \(([0-9][^)-]*)(-[^)]*)?\)\s*$`)

func parseGemfileLock(file string, data []byte) ([]model.Component, error) {
	var components []model.Component
	section := ""
	for number, line := range strings.Split(string(data), "\n") {
		if line != "" && line[0] != ' ' {
			section = strings.TrimSpace(line)
			continue
		}
		match := gemLine.FindStringSubmatch(line)
		if section != "GEM" || match == nil {
			continue
		}
		if component, ok := pkg(model.EcosystemRubyGems, match[1], match[2], file, number+1); ok {
			components = append(components, component)
		}
	}
	return components, nil
}
