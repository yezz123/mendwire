package inventory

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/yezz123/mendwire/internal/model"
)

var (
	// White space alone begins neither a section nor a gem.
	gemSection = regexp.MustCompile(`^[^\s\v]`)
	gemStart   = regexp.MustCompile(`^ {4}[^\s\v]`)

	gemSectionName = regexp.MustCompile(`^[A-Z][A-Z ]*$`)
	gemLine        = regexp.MustCompile(`^ {4}([A-Za-z0-9._-]+) \(([0-9][^)-]*)(-[^)]*)?\)\s*$`)
)

// parseGemfileLock reads the section GEM. A line that is not understood is an
// error, because the gems below it could be missing without a word. Git leaves
// such lines in a file with a conflict.
func parseGemfileLock(file string, data []byte) ([]model.Component, error) {
	var components []model.Component
	section := ""
	for i, line := range strings.Split(string(data), "\n") {
		understood := true
		switch {
		case gemSection.MatchString(line):
			section = strings.TrimSpace(line)
			understood = gemSectionName.MatchString(section)
		case section == "GEM" && gemStart.MatchString(line):
			var match []string
			if match = gemLine.FindStringSubmatch(line); match == nil {
				understood = false
			} else if component, ok := pkg(model.EcosystemRubyGems, match[1], match[2], file, i+1); ok {
				components = append(components, component)
			}
		}
		if !understood {
			return nil, fmt.Errorf("line %d: not a Gemfile.lock line we understand", i+1)
		}
	}
	return components, nil
}
