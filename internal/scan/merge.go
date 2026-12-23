package scan

import (
	"cmp"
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
	var confirmed, reported []model.Finding // only a report from another tool knows the reported ones
	for _, group := range byPlace {
		for _, same := range groupReports(group) {
			finding := combine(same)
			for _, id := range finding.Advisory.IDs() {
				if url := briefings[id]; url != "" {
					finding.Advisory.Briefing = url
				}
			}
			if slices.ContainsFunc(same, func(match source.Match) bool { return !match.Report }) {
				confirmed = append(confirmed, finding)
			} else {
				reported = append(reported, finding)
			}
		}
	}
	slices.SortFunc(confirmed, model.CompareFindings)
	describeFromFeeds(reported, confirmed)
	findings := slices.Concat(confirmed, reported)
	slices.SortFunc(findings, model.CompareFindings)
	return findings
}

// groupReports groups the feeds' matches by alias. A report from another tool
// joins every group it shares an ID with, but never joins two groups into one,
// so an untrusted report cannot hide one vulnerability behind another.
func groupReports(matches []source.Match) [][]source.Match {
	feeds, reports := splitReports(matches)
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
	var loose []source.Match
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

// splitReports separates what the feeds say from what other tools reported.
func splitReports(matches []source.Match) (feeds, reports []source.Match) {
	for _, match := range matches {
		if match.Report {
			reports = append(reports, match)
		} else {
			feeds = append(feeds, match)
		}
	}
	return feeds, reports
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
// rewrite them. The first confirmed finding counts. The reported one keeps its
// own IDs, and its severity never drops.
func describeFromFeeds(reported, confirmed []model.Finding) {
	trusted := map[string]model.Advisory{}
	for _, finding := range confirmed {
		if _, known := trusted[finding.Advisory.ID]; !known {
			trusted[finding.Advisory.ID] = finding.Advisory
		}
	}
	for i := range reported {
		advisory := &reported[i].Advisory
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
	matches, reports := splitReports(matches)
	if len(matches) == 0 {
		matches, reports = reports, nil
	}
	slices.SortStableFunc(matches, func(a, b source.Match) int { return compareIDs(a.Advisory.ID, b.Advisory.ID) })
	finding := model.Finding{Component: matches[0].Component, Advisory: matches[0].Advisory}
	compare := version.Order(finding.Component.Kind)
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
		if finding.FixedVersion == "" || compare(match.Fixed, finding.FixedVersion) > 0 {
			finding.FixedVersion = match.Fixed
		}
	}
	slices.SortFunc(ids, compareIDs)
	ids = slices.Compact(ids)
	merged.ID, merged.Aliases = ids[0], ids[1:]
	for _, report := range reports {
		merged.Sources = append(merged.Sources, report.Advisory.Sources...)
	}
	slices.Sort(merged.Sources)
	merged.Sources = slices.Compact(merged.Sources)
	return finding
}

// compareIDs puts the ID that most people understand first.
func compareIDs(a, b string) int {
	return cmp.Or(preference(a)-preference(b), strings.Compare(a, b))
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
