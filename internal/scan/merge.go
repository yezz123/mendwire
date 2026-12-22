package scan

import (
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/source"
	"github.com/yezz123/mendwire/internal/version"
)

// Merge turns matches into findings, joining reports of the same vulnerability
// that carry different IDs, and marks those with a briefing.
func Merge(matches []source.Match, briefings map[string]string) []model.Finding {
	type place struct {
		key, path string
		line      int
	}
	byPlace := map[place][]source.Match{}
	for _, match := range matches {
		component := match.Component
		at := place{component.Key(), component.Path, component.Line}
		byPlace[at] = append(byPlace[at], match)
	}
	var findings []model.Finding
	for _, group := range byPlace {
		for _, same := range groupByAlias(group) {
			finding := combine(same)
			for _, id := range finding.Advisory.IDs() {
				if url := briefings[id]; url != "" {
					finding.Advisory.Briefing = url
				}
			}
			findings = append(findings, finding)
		}
	}
	slices.SortFunc(findings, model.CompareFindings)
	return findings
}

// groupByAlias splits matches into sets connected by a shared ID.
func groupByAlias(matches []source.Match) [][]source.Match {
	parent := make([]int, len(matches))
	for i := range parent {
		parent[i] = i
	}
	var root func(int) int
	root = func(i int) int {
		if parent[i] != i {
			parent[i] = root(parent[i])
		}
		return parent[i]
	}
	first := map[string]int{}
	for i, match := range matches {
		for _, id := range match.Advisory.IDs() {
			if earlier, seen := first[id]; seen {
				parent[root(i)] = root(earlier)
			} else {
				first[id] = i
			}
		}
	}
	groups := map[int][]source.Match{}
	for i, match := range matches {
		groups[root(i)] = append(groups[root(i)], match)
	}
	var all [][]source.Match
	for _, group := range groups {
		all = append(all, group)
	}
	return all
}

// combine joins matches of one vulnerability. It keeps the highest severity,
// and the highest fixed version so that the fix satisfies every source.
func combine(matches []source.Match) model.Finding {
	slices.SortStableFunc(matches, func(a, b source.Match) int {
		if order := preference(a.Advisory.ID) - preference(b.Advisory.ID); order != 0 {
			return order
		}
		return strings.Compare(a.Advisory.ID, b.Advisory.ID)
	})
	finding := model.Finding{Component: matches[0].Component, Advisory: matches[0].Advisory}
	merged := &finding.Advisory
	merged.Sources = nil
	var ids []string
	for _, match := range matches {
		advisory := match.Advisory
		ids = append(ids, advisory.IDs()...)
		merged.Sources = append(merged.Sources, advisory.Sources...)
		merged.Severity = max(merged.Severity, advisory.Severity)
		if merged.Summary == "" {
			merged.Summary = advisory.Summary
		}
		if merged.Briefing == "" {
			merged.Briefing = advisory.Briefing
		}
		if merged.Published.IsZero() || !advisory.Published.IsZero() && advisory.Published.Before(merged.Published) {
			merged.Published = advisory.Published
		}
		if version.Compare(match.Fixed, finding.FixedVersion) > 0 || finding.FixedVersion == "" {
			finding.FixedVersion = match.Fixed
		}
	}
	slices.SortFunc(ids, func(a, b string) int {
		if order := preference(a) - preference(b); order != 0 {
			return order
		}
		return strings.Compare(a, b)
	})
	ids = slices.Compact(ids)
	merged.ID, merged.Aliases = ids[0], ids[1:]
	slices.Sort(merged.Sources)
	merged.Sources = slices.Compact(merged.Sources)
	return finding
}

// preference ranks ID schemes by how widely they are understood.
func preference(id string) int {
	switch {
	case strings.HasPrefix(id, "CVE-"):
		return 0
	case strings.HasPrefix(id, "GHSA-"):
		return 1
	default:
		return 2
	}
}
