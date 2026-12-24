package version

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/model"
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
	// LineFixes are fixes inside the range, one for each older release line.
	LineFixes []string
}

// exact returns the range holding a single version.
func exact(value string) Range { return Range{Introduced: value, LastAffected: value} }

// Contains reports whether the version falls inside the range and lacks the fix.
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
	if r.LastAffected != "" && Compare(value, r.LastAffected) > 0 {
		return false
	}
	return !r.Patched(value, r.Fixes())
}

// Fixes returns the fixes of all release lines.
func (r Range) Fixes() []string {
	if r.Fixed == "" {
		return r.LineFixes
	}
	return append(slices.Clone(r.LineFixes), r.Fixed)
}

// IsExact reports whether the range holds a single version.
func (r Range) IsExact() bool { return r.LastAffected != "" && r.Introduced == r.LastAffected }

// Open reports whether the range has no end, or only the end of a release line
// such as 16.x, which gets new versions too.
func (r Range) Open() bool {
	return r.Fixed == "" && (r.LastAffected == "" || strings.HasSuffix(r.LastAffected, endOfLine))
}

// endOfLine is longer than any date, which some projects use as a number.
const endOfLine = ".999999999999999"

// EndOf returns the end of a release line such as "19" or "19.*", which sorts
// after every version on that line.
func EndOf(line string) string { return strings.TrimRight(line, ".*xX") + endOfLine }

// Check returns an error when a bound is not a version, or when no version is
// inside the range.
func (r Range) Check() error {
	for _, bound := range append([]string{r.Introduced, r.Fixed, r.LastAffected}, r.LineFixes...) {
		if bound != "" && (!versionPattern.MatchString(bound) || unclear.MatchString(bound)) {
			return fmt.Errorf("cannot read %q", bound)
		}
	}
	upper := cmp.Or(r.Fixed, r.LastAffected)
	if r.Introduced == "" || upper == "" {
		return nil
	}
	if order := Compare(r.Introduced, upper); order > 0 || order == 0 && (r.Fixed != "" || r.AfterIntroduced) {
		return fmt.Errorf("the range from %s holds no version", r.Introduced)
	}
	return nil
}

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
		if !r.Open() && r.Contains(value) {
			return r, true
		}
	}
	for _, r := range rs {
		if r.Open() && r.Contains(value) && !rs.fixedSince(r.Introduced, value) {
			return r, true
		}
	}
	return Range{}, false
}

// fixedSince reports whether the version includes a fix of its own release
// line that is newer than the version that introduced the flaw.
func (rs Ranges) fixedSince(introduced, value string) bool {
	return slices.ContainsFunc(rs, func(r Range) bool {
		return slices.ContainsFunc(r.Fixes(), func(fix string) bool {
			return SameLine(value, fix, 2) && Compare(value, fix) >= 0 && Compare(fix, introduced) > 0
		})
	})
}

// Line returns the fixes on a release line such as "26", or "" for every line,
// and whether any version on it is affected.
func (rs Ranges) Line(line string) (fixes []string, affected bool) {
	depth := len(Release(line))
	for _, r := range rs {
		for _, fix := range r.Fixes() {
			if SameLine(line, fix, depth) {
				fixes = append(fixes, fix)
			}
		}
		// Two spans overlap when one of them starts inside the other.
		affected = affected || r.Contains(line) || SameLine(line, r.Introduced, depth)
	}
	return fixes, affected
}

// Patched reports whether a version in the range already includes one of the
// fixes. Maintainers often publish only ">= 1.0" as affected and list the fixed
// releases separately, so an open range means nothing until it is read together
// with them. A fix from before the range does not count: the flaw came back.
func (r Range) Patched(value string, fixes []string) bool {
	for depth := 2; depth >= 0; depth-- {
		var line []string
		for _, fix := range fixes {
			if SameLine(value, fix, depth) && Compare(fix, r.Introduced) > 0 {
				line = append(line, fix)
			}
		}
		if len(line) == 0 {
			continue
		}
		if depth == 2 {
			return Compare(value, slices.MinFunc(line, Compare)) >= 0
		}
		return Compare(value, slices.MaxFunc(line, Compare)) >= 0
	}
	return false
}

// NearestFix returns the smallest candidate newer than the component, which is
// on the same release line when that line has a fix. It returns "" when none is
// newer.
func NearestFix(component model.Component, candidates []string) string {
	compare, nearest := Order(component), ""
	for _, candidate := range candidates {
		if candidate != "" && compare(candidate, component.Version) > 0 && (nearest == "" || compare(candidate, nearest) < 0) {
			nearest = candidate
		}
	}
	return nearest
}
