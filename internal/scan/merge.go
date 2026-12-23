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
	var unconfirmed []int // findings that only a report from another tool knows
	for _, group := range byPlace {
		for _, same := range groupReports(group) {
			finding := combine(same)
			for _, id := range finding.Advisory.IDs() {
				if url := briefings[id]; url != "" {
					finding.Advisory.Briefing = url
				}
			}
			if !slices.ContainsFunc(same, func(match source.Match) bool { return !match.Report }) {
				unconfirmed = append(unconfirmed, len(findings))
			}
			findings = append(findings, finding)
		}
	}
	describeFromFeeds(findings, unconfirmed)
	slices.SortFunc(findings, model.CompareFindings)
	return findings
}

// groupReports groups the feeds' matches by alias. A report from another tool
// joins every group it shares an ID with, but never joins two groups into one,
// so an untrusted report cannot hide one vulnerability behind another.
func groupReports(matches []source.Match) [][]source.Match {
	var feeds, reports, loose []source.Match
	for _, match := range matches {
		if match.Report {
			reports = append(reports, match)
		} else {
			feeds = append(feeds, match)
		}
	}
	groups := groupByAlias(feeds)
	known := make([]map[string]bool, len(groups))
	for i, group := range groups {
		known[i] = map[string]bool{}
		for _, match := range group {
			for _, id := range match.Advisory.IDs() {
				known[i][id] = true
			}
		}
	}
	for _, report := range reports {
		joined := false
		for i := range groups {
			if slices.ContainsFunc(report.Advisory.IDs(), func(id string) bool { return known[i][id] }) {
				groups[i] = append(groups[i], report)
				joined = true
			}
		}
		if !joined {
			loose = append(loose, report)
		}
	}
	return append(groups, groupByID(loose)...)
}

// groupByID groups matches that carry the same primary ID.
func groupByID(matches []source.Match) [][]source.Match {
	var groups [][]source.Match
	index := map[string]int{}
	for _, match := range matches {
		if i, seen := index[match.Advisory.ID]; seen {
			groups[i] = append(groups[i], match)
			continue
		}
		index[match.Advisory.ID] = len(groups)
		groups = append(groups, []source.Match{match})
	}
	return groups
}

// describeFromFeeds gives a finding that only a report knows the summary and
// link that a feed gave the same vulnerability elsewhere, so a report cannot
// rewrite them. Its own IDs stay, and its severity never drops.
func describeFromFeeds(findings []model.Finding, unconfirmed []int) {
	trusted := map[string]model.Advisory{}
	for i, finding := range findings {
		if !slices.Contains(unconfirmed, i) {
			trusted[finding.Advisory.ID] = finding.Advisory
		}
	}
	for _, i := range unconfirmed {
		advisory := &findings[i].Advisory
		if feed, ok := trusted[advisory.ID]; ok {
			advisory.Summary, advisory.URL = feed.Summary, feed.URL
			advisory.Severity = max(advisory.Severity, feed.Severity)
		}
	}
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
// and the highest fixed version so that the fix satisfies every source. A
// report from another tool is untrusted: when a feed also reports the
// vulnerability, the report only adds its name to the sources.
func combine(matches []source.Match) model.Finding {
	var feeds, reports []source.Match
	for _, match := range matches {
		if match.Report {
			reports = append(reports, match)
		} else {
			feeds = append(feeds, match)
		}
	}
	if len(feeds) > 0 {
		matches = feeds
	} else {
		reports = nil
	}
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
	for _, report := range reports {
		merged.Sources = append(merged.Sources, report.Advisory.Sources...)
	}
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
