package inventory

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/yezz123/mendwire/internal/model"
)

var (
	gemSection = regexp.MustCompile(`^[^\s\v]`) // white space alone does not end a section
	gemStart   = regexp.MustCompile(`^ {4}[^\s\v]`)
	gemLine    = regexp.MustCompile(`^ {4}([A-Za-z0-9._-]+) \(([0-9][^)-]*)(-[^)]*)?\)\s*$`)
)

func parseGemfileLock(file string, data []byte) ([]model.Component, error) {
	var components []model.Component
	section := ""
	for number, line := range strings.Split(string(data), "\n") {
		if gemSection.MatchString(line) {
			section = strings.TrimSpace(line)
			continue
		}
		if section != "GEM" || !gemStart.MatchString(line) {
			continue
		}
		match := gemLine.FindStringSubmatch(line)
		if match == nil {
			return nil, fmt.Errorf("line %d: not a Gemfile.lock line we understand", number+1)
		}
		if component, ok := pkg(model.EcosystemRubyGems, match[1], match[2], file, number+1); ok {
			components = append(components, component)
		}
	}
	return components, nil
}
