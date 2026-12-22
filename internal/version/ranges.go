package version

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Range is a span of affected versions. An empty bound is open.
type Range struct {
	// Introduced is the first affected version.
	Introduced string
	// AfterIntroduced excludes Introduced itself, for "> 1.0" ranges.
	AfterIntroduced bool
	// Fixed is the first version that is no longer affected.
	Fixed string
	// LastAffected is the last affected version, for ranges without a fix.
	LastAffected string
}

// Exact returns the range holding a single version.
func Exact(value string) Range { return Range{Introduced: value, LastAffected: value} }

// Contains reports whether the version falls inside the range.
func (r Range) Contains(value string) bool {
	if r.Introduced != "" && r.Introduced != "0" {
		order := Compare(value, r.Introduced)
		if order < 0 || order == 0 && r.AfterIntroduced {
			return false
		}
	}
	if r.Fixed != "" && Compare(value, r.Fixed) >= 0 {
		return false
	}
	return r.LastAffected == "" || Compare(value, r.LastAffected) <= 0
}

// IsExact reports whether the range holds a single version.
func (r Range) IsExact() bool { return r.LastAffected != "" && r.Introduced == r.LastAffected }

// open reports whether the range has no upper bound.
func (r Range) open() bool { return r.Fixed == "" && r.LastAffected == "" }

// Ranges is the set of spans one advisory affects.
type Ranges []Range

// Affected returns the range containing the version.
//
// Vendors often add an open-ended range for unsupported releases next to the
// bounded ranges of supported ones, such as nginx's 0.5.33 to * beside 1.30.0
// to 1.30.7. A version already past the fix on its own release line is
// therefore not affected, even though the open range contains it.
func (rs Ranges) Affected(value string) (Range, bool) {
	for _, r := range rs {
		if !r.open() && r.Contains(value) {
			return r, true
		}
	}
	for _, r := range rs {
		if r.Fixed != "" && SameLine(value, r.Fixed, 2) && Compare(value, r.Fixed) >= 0 {
			return Range{}, false
		}
	}
	for _, r := range rs {
		if r.open() && r.Contains(value) {
			return r, true
		}
	}
	return Range{}, false
}

// NearestFix returns the smallest candidate newer than the version, preferring
// one on the same release line. It returns "" when none is newer.
func NearestFix(value string, candidates []string) string {
	newer := slices.DeleteFunc(slices.Clone(candidates), func(candidate string) bool {
		return candidate == "" || Compare(candidate, value) <= 0
	})
	if len(newer) == 0 {
		return ""
	}
	slices.SortFunc(newer, Compare)
	for depth := 2; depth > 0; depth-- {
		for _, candidate := range newer {
			if SameLine(candidate, value, depth) {
				return candidate
			}
		}
	}
	return newer[0]
}

var (
	termPattern   = regexp.MustCompile(`^(>=|<=|==|>|<|=)?\s*[vV]?(\d[0-9A-Za-z.\-+!]*)$`)
	spanPattern   = regexp.MustCompile(`^[vV]?(\d\S*)\s+(?:-|to|through)\s+[vV]?(\d\S*)$`)
	linePattern   = regexp.MustCompile(`^(?:=|==)?\s*[vV]?(\d+(?:\.\d+)*)\.[xX*]$`)
	spacedPattern = regexp.MustCompile(`(>=|<=|==|>|<|=)\s*`)
)

// ParseRanges reads the affected-version text of a GitHub repository advisory.
// Maintainers type this field by hand, so it accepts the forms seen in
// practice: ">= 1.0, < 1.2", "< 1.2 || >= 2.0, < 2.1", "1.0 - 1.5", "16.x", and
// plain lists of versions. Anything else is an error, because guessing could hide a
// vulnerability.
func ParseRanges(text string) (Ranges, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return nil, fmt.Errorf("no affected versions given")
	}
	if text == "*" || strings.EqualFold(text, "all") || strings.EqualFold(text, "all versions") {
		return Ranges{{}}, nil
	}
	var ranges Ranges
	for _, group := range strings.Split(text, "||") {
		parsed, err := parseGroup(group)
		if err != nil {
			return nil, fmt.Errorf("affected versions %q: %w", text, err)
		}
		ranges = append(ranges, parsed...)
	}
	return ranges, nil
}

func parseGroup(group string) (Ranges, error) {
	var ranges Ranges
	current, started := Range{}, false
	flush := func() {
		if started {
			ranges = append(ranges, current)
		}
		current, started = Range{}, false
	}
	for _, term := range splitTerms(group) {
		if span := spanPattern.FindStringSubmatch(term); span != nil {
			flush()
			ranges = append(ranges, Range{Introduced: span[1], LastAffected: span[2]})
			continue
		}
		if line := linePattern.FindStringSubmatch(term); line != nil {
			flush()
			ranges = append(ranges, Range{Introduced: line[1], Fixed: nextLine(line[1])})
			continue
		}
		match := termPattern.FindStringSubmatch(term)
		if match == nil || strings.HasSuffix(strings.ToLower(match[2]), ".x") {
			return nil, fmt.Errorf("cannot read %q", term)
		}
		operator, value := match[1], match[2]
		switch operator {
		case "", "=", "==":
			flush()
			ranges = append(ranges, Exact(value))
		case ">=", ">":
			flush() // a new lower bound starts the next span
			current, started = Range{Introduced: value, AfterIntroduced: operator == ">"}, true
		case "<":
			if !current.open() {
				flush()
			}
			current.Fixed, started = value, true
		case "<=":
			if !current.open() {
				flush()
			}
			current.LastAffected, started = value, true
		}
	}
	flush()
	if len(ranges) == 0 {
		return nil, fmt.Errorf("no versions found")
	}
	return ranges, nil
}

// nextLine returns the start of the release line after the given one, so "16"
// gives "17" and "1.9" gives "1.10".
func nextLine(line string) string {
	parts := strings.Split(line, ".")
	last, err := strconv.Atoi(parts[len(parts)-1])
	if err != nil {
		return line
	}
	parts[len(parts)-1] = strconv.Itoa(last + 1)
	return strings.Join(parts, ".")
}

// splitTerms breaks a group on commas, and on spaces before an operator so that
// ">=1.0 <1.2" reads as two terms.
func splitTerms(group string) []string {
	group = spacedPattern.ReplaceAllString(group, ",$1")
	var terms []string
	for _, term := range strings.Split(group, ",") {
		if term = strings.TrimSpace(term); term != "" {
			terms = append(terms, term)
		}
	}
	return terms
}

// ParseList splits a comma-separated list of versions, dropping anything that
// does not start with a digit.
func ParseList(text string) []string {
	var versions []string
	for _, item := range strings.FieldsFunc(text, func(r rune) bool { return r == ',' || r == '|' || r == ' ' }) {
		item = strings.TrimLeft(item, "vV>=~^")
		if item != "" && isDigit(item[0]) {
			versions = append(versions, item)
		}
	}
	return versions
}
