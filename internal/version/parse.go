package version

import (
	"cmp"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// versionForm finds one version. "1.0.0..1.2.0" and "3.0.0+" are not one.
const versionForm = `[vV]?(\d+(?:[.\-+!]?[0-9A-Za-z]+)*)`

var (
	versionPattern = regexp.MustCompile(`^` + versionForm + `$`)
	termPattern    = regexp.MustCompile(`^(>=|<=|==|>|<|=)?\s*` + versionForm + `$`)
	spanPattern    = regexp.MustCompile(`^` + versionForm + `\s+(?:-|to|through)\s+` + versionForm + `$`)
	linePattern    = regexp.MustCompile(`^(?:=|==)?\s*[vV]?(\d+(?:\.\d+)*)\.[xX*]$`)
	listPattern    = regexp.MustCompile(`^\d\S*(\s+\d\S*)+$`)
	bareLower      = regexp.MustCompile(`(^|,)\s*[vV]?(\d[^\s,<>=]*)\s*(<=?)`)
	spacedPattern  = regexp.MustCompile(`(>=|<=|==|>|<|=)\s*`)

	// tightSpan finds a second version behind a "-". A longer number is a date,
	// as in the nightly build 1.0.0-20261201.1.
	tightSpan = regexp.MustCompile(`^(\S+?)-[vV]?(\d{1,5}(?:\.\d{1,5})+(?:\D\S*)?)$`)
	// unclear finds what may mean more than one thing, such as "1.x.0" or "16-18".
	unclear = regexp.MustCompile(`\.[xX](\.|$)|^\d+-\d+$`)
)

// ParseRanges reads the affected-version text of a GitHub repository advisory.
// Maintainers type this field by hand, so it accepts the forms seen in
// practice: ">= 1.0, < 1.2", "< 1.2 || >= 2.0, < 2.1", "< 6.2; 7.0.0 < 7.2.0",
// "1.0 - 1.5", "1.0.0-1.5.0", "16.x", and plain lists of versions. Anything
// else is an error, because guessing could hide a vulnerability. The ranges
// next to the error are the ones that it could read.
func ParseRanges(text string) (Ranges, error) {
	text = strings.TrimSpace(text)
	if text == "*" || strings.EqualFold(text, "all") || strings.EqualFold(text, "all versions") {
		return Ranges{{}}, nil
	}
	groups := strings.FieldsFunc(spelling.Replace(text), isSeparator)
	if len(groups) == 0 {
		return nil, errors.New("no affected versions given")
	}
	var ranges Ranges
	var unread error
	for _, group := range groups {
		parsed, err := parseGroup(group)
		if err != nil && unread == nil {
			unread = fmt.Errorf("affected versions %q: %w", text, err)
		}
		ranges = append(ranges, parsed...)
	}
	return ranges, unread
}

// spelling rewrites operators that maintainers type in other ways.
var spelling = strings.NewReplacer("≤", "<=", "≥", ">=", "=<", "<=", "=>", ">=", " and ", ", ")

// isSeparator reports whether the character separates alternatives.
func isSeparator(r rune) bool { return r == '|' || r == ';' }

func parseGroup(group string) (Ranges, error) {
	var parsed groupParser
	for _, term := range splitTerms(group) {
		if err := parsed.add(term); err != nil {
			return nil, err
		}
	}
	parsed.finish()
	if len(parsed.ranges) == 0 {
		return nil, errors.New("no versions found")
	}
	var unread error
	ranges := slices.DeleteFunc(parsed.ranges, func(r Range) bool {
		err := r.Check()
		unread = cmp.Or(unread, err)
		return err != nil
	})
	return ranges, unread
}

// groupParser joins the terms of a group. A lower and an upper bound make one
// range, so the current one stays open until a term does not belong to it.
type groupParser struct {
	ranges  Ranges
	current Range
	started bool
}

// add reads the next term.
func (p *groupParser) add(term string) error {
	if span := spanPattern.FindStringSubmatch(term); span != nil {
		p.whole(spanBetween(span[1], span[2]))
		return nil
	}
	if line := linePattern.FindStringSubmatch(term); line != nil {
		p.whole(Range{Introduced: line[1], LastAffected: EndOf(line[1])})
		return nil
	}
	match := termPattern.FindStringSubmatch(term)
	if match == nil {
		return fmt.Errorf("cannot read %q", term)
	}
	switch operator, value := match[1], match[2]; operator {
	case ">=", ">":
		p.lower(value, operator == ">")
	case "<", "<=":
		p.upper(value, operator == "<=")
	default:
		p.whole(exactOrSpan(value))
	}
	return nil
}

// whole adds a range that is complete by itself.
func (p *groupParser) whole(r Range) {
	p.finish()
	p.ranges = append(p.ranges, r)
}

// lower adds a lower bound. It starts the next range, unless it completes one
// that was written backwards, as in "<= 2.0.5, > 2".
func (p *groupParser) lower(value string, after bool) {
	upper := p.current.Fixed + p.current.LastAffected
	if p.current.Introduced != "" || upper == "" || Compare(value, upper) > 0 {
		p.finish()
	}
	p.current.Introduced, p.current.AfterIntroduced, p.started = value, after, true
}

// upper adds an upper bound to the current range, or to a new one when that has
// one already.
func (p *groupParser) upper(value string, included bool) {
	if !p.current.Open() {
		p.finish()
	}
	if included {
		p.current.LastAffected = value
	} else {
		p.current.Fixed = value
	}
	p.started = true
}

// finish ends the current range.
func (p *groupParser) finish() {
	if p.started {
		p.ranges = append(p.ranges, p.current)
	}
	p.current, p.started = Range{}, false
}

// spanBetween returns the span from the first version to the last one. Either
// may be a whole release line, as in "1.2.x - 1.4.x".
func spanBetween(first, last string) Range {
	if line := linePattern.FindStringSubmatch(first); line != nil {
		first = line[1]
	}
	if line := linePattern.FindStringSubmatch(last); line != nil {
		last = EndOf(line[1])
	}
	return Range{Introduced: first, LastAffected: last}
}

// exactOrSpan reads "1.0.0" and "1.0.0-1.2.0". No span ends before it starts,
// so 2.4.1-1.1 is one version.
func exactOrSpan(value string) Range {
	if span := tightSpan.FindStringSubmatch(value); span != nil && Compare(span[1], span[2]) <= 0 {
		return spanBetween(span[1], span[2])
	}
	return Exact(value)
}

// splitTerms breaks a group into single comparisons. Besides commas it splits
// on spaces before an operator (">=1.0 <1.2") and between bare versions
// ("1.0 1.1"), and it reads "7.0.0 < 7.2.0" as a span.
func splitTerms(group string) []string {
	group = bareLower.ReplaceAllString(group, "$1>=$2,$3")
	group = spacedPattern.ReplaceAllString(group, ",$1")
	var terms []string
	for term := range strings.SplitSeq(group, ",") {
		term = strings.TrimSpace(strings.TrimRight(term, " .")) // a full stop ends the text, not a version
		switch {
		case term == "":
		case listPattern.MatchString(term) && !spanPattern.MatchString(term):
			terms = append(terms, strings.Fields(term)...)
		default:
			terms = append(terms, term)
		}
	}
	return terms
}

var listedVersion = regexp.MustCompile(`^\d+(\.\d+)*([.\-]?[0-9A-Za-z]+)*$`)

// ParseList reads the text of an advisory's patched versions, such as
// "19.0.9, 19.1.10" or ">=1.16.0". It reports false when any part is not a
// version, as in "16.3.?" or "next release".
func ParseList(text string) ([]string, bool) {
	var versions []string
	text = spacedPattern.ReplaceAllString(spelling.Replace(text), " $1")
	for _, item := range strings.FieldsFunc(text, func(r rune) bool { return isSeparator(r) || r == ',' || r == ' ' }) {
		upper := strings.HasPrefix(item, "<") // the end of the fixed line, not a fix
		item = strings.TrimSuffix(strings.TrimLeft(item, "vV<>=~^"), "+")
		switch {
		case upper || item == "" || strings.EqualFold(item, "and") || strings.EqualFold(item, "or") || strings.EqualFold(item, "later"):
		case listedVersion.MatchString(item):
			versions = append(versions, item)
		default:
			return nil, false
		}
	}
	return versions, true
}
