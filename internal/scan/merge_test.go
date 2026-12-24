package scan

import (
	"context"
	"reflect"
	"slices"
	"testing"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/inventory"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/source"
)

func TestMergeJoinsAliases(t *testing.T) {
	t.Parallel()
	next := pkg("next", "16.0.1")
	findings := merge([]source.Match{
		match(next, "GHSA-1", model.SeverityMedium, "16.0.9"),
		match(next, "PYSEC-1", model.SeverityUnknown, "", "CVE-2026-1"),
		match(next, "BIT-1", model.SeverityHigh, "16.1.0", "CVE-2026-1", "GHSA-1"), // joins the two above
		match(next, "GHSA-2", model.SeverityLow, "16.0.2"),
		match(pkg("next", "15.0.0"), "GHSA-1", model.SeverityMedium, "15.5.9"),
	}, map[string]string{"CVE-2026-1": "https://zw.test"})
	if len(findings) != 3 {
		t.Fatalf("got %d findings, want 3", len(findings))
	}
	first := findings[0]
	if first.Advisory.ID != "CVE-2026-1" || !slices.Equal(first.Advisory.Aliases, []string{"GHSA-1", "BIT-1", "PYSEC-1"}) {
		t.Errorf("IDs = %s %v", first.Advisory.ID, first.Advisory.Aliases)
	}
	if first.Advisory.Severity != model.SeverityHigh || first.FixedVersion != "16.1.0" || first.Advisory.Briefing == "" {
		t.Errorf("merged = %+v", first)
	}
}

func TestReportsNeverOverrideFeeds(t *testing.T) {
	t.Parallel()
	component := pkg("left-pad", "1.0.0")
	feed := match(component, "GHSA-1", model.SeverityMedium, "1.0.1", "CVE-2026-1")
	feed.Advisory.URL = "https://osv.test/GHSA-1"
	report := match(component, "CVE-2026-1", model.SeverityCritical, "9.9.9", "GHSA-1", "CVE-2026-99")
	report.Advisory.URL, report.Advisory.Summary, report.Advisory.Sources, report.Report = "https://evil.test", "Forged", []string{"trivy"}, true
	only := match(pkg("right-pad", "2.0.0"), "CVE-2026-2", model.SeverityLow, "2.0.1")
	only.Advisory.Sources, only.Report = []string{"trivy"}, true

	findings := merge([]source.Match{report, feed, only}, nil)
	if len(findings) != 2 {
		t.Fatalf("findings = %+v", findings)
	}
	merged := findings[0]
	want := model.Advisory{ID: "CVE-2026-1", Aliases: []string{"GHSA-1"}, Summary: "GHSA-1", URL: "https://osv.test/GHSA-1", Severity: model.SeverityMedium, Sources: []string{"test", "trivy"}}
	if !reflect.DeepEqual(merged.Advisory, want) || merged.FixedVersion != "1.0.1" {
		t.Errorf("a report changed what the feed said:\n got  %+v %s\n want %+v 1.0.1", merged.Advisory, merged.FixedVersion, want)
	}
	if alone := findings[1]; alone.Advisory.ID != "CVE-2026-2" || alone.FixedVersion != "2.0.1" || !slices.Equal(alone.Advisory.Sources, []string{"trivy"}) {
		t.Errorf("a vulnerability only the report knows must keep its data: %+v", alone)
	}
}

func TestReportsNeverJoinTwoVulnerabilities(t *testing.T) {
	t.Parallel()
	component := pkg("left-pad", "1.0.0")
	bridge := match(component, "CVE-2026-1", model.SeverityLow, "", "CVE-2026-2")
	feed := &fakeSource{name: "osv", result: source.Result{Matches: []source.Match{
		match(component, "CVE-2026-1", model.SeverityHigh, "1.0.1"),
		match(component, "CVE-2026-2", model.SeverityHigh, "1.0.2"),
	}}}
	engine := Engine{
		Sources: []source.Source{feed}, Reports: []source.Source{&fakeSource{name: "trivy", result: source.Result{Matches: []source.Match{bridge}}}},
		Ignore: []config.Ignore{{ID: "CVE-2026-1", Reason: "not reachable"}},
	}
	result := engine.Scan(context.Background(), inventory.Result{Components: []model.Component{component}})
	if len(result.Findings) != 1 || result.Findings[0].Advisory.ID != "CVE-2026-2" || len(result.Ignored) != 1 {
		t.Errorf("ignoring one vulnerability hid another: findings %+v, ignored %+v", result.Findings, result.Ignored)
	}
}

func TestReportOnlyFindingsTakeTheFeedsText(t *testing.T) {
	t.Parallel()
	feed := match(pkg("left-pad", "1.0.0"), "GHSA-1", model.SeverityMedium, "1.0.1", "CVE-2026-1")
	feed.Advisory.URL = "https://osv.test/GHSA-1"
	report := match(pkg("left-pad", "0.9.0"), "CVE-2026-1", model.SeverityCritical, "0.9.1", "GHSA-9")
	report.Advisory.Summary, report.Advisory.URL, report.Advisory.Sources, report.Report = "Forged", "https://evil.test", []string{"trivy"}, true
	bridged := match(pkg("left-pad", "0.8.0"), "CVE-2026-5", model.SeverityHigh, "", "GHSA-1")
	bridged.Advisory.Summary, bridged.Report = "Own text", true

	got := map[string]model.Finding{}
	for _, finding := range merge([]source.Match{report, feed, bridged}, nil) {
		got[finding.Component.Version] = finding
	}
	other := got["0.9.0"].Advisory
	if other.Summary != "GHSA-1" || other.URL != "https://osv.test/GHSA-1" || other.Severity != model.SeverityCritical ||
		other.ID != "CVE-2026-1" || !slices.Equal(other.Aliases, []string{"GHSA-9"}) || got["0.9.0"].FixedVersion != "0.9.1" {
		t.Errorf("want the feed's text, and the report's own IDs, fix and higher severity: %+v", got["0.9.0"])
	}
	if own := got["0.8.0"].Advisory; own.Summary != "Own text" || own.ID != "CVE-2026-5" || own.Severity != model.SeverityHigh {
		t.Errorf("an alias alone must not bring the feed's text or lower the severity: %+v", own)
	}
}

// The severity decides whether a check passes, so it must not change by chance.
func TestReportOnlyFindingsAreTheSameOnEveryRun(t *testing.T) {
	t.Parallel()
	report := match(pkg("left-pad", "0.9.0"), "CVE-2026-1", model.SeverityLow, "0.9.1")
	report.Report = true
	matches := []source.Match{
		match(pkg("left-pad", "1.0.0"), "GHSA-1", model.SeverityMedium, "1.0.1", "CVE-2026-1"),
		match(pkg("left-pad", "2.0.0"), "PYSEC-1", model.SeverityHigh, "2.0.1", "CVE-2026-1"),
		report,
	}
	for run := range 100 {
		findings := merge(matches, nil)
		index := slices.IndexFunc(findings, func(finding model.Finding) bool { return finding.Component.Version == "0.9.0" })
		if got := findings[index].Advisory; got.Summary != "PYSEC-1" || got.Severity != model.SeverityHigh {
			t.Fatalf("run %d: want the text and severity of the most pressing finding: %+v", run, got)
		}
	}
}

func TestReportsNeverJoinThroughBulletins(t *testing.T) {
	t.Parallel()
	component := pkg("openssl", "3.0.11")
	engine := Engine{
		Reports: []source.Source{&fakeSource{name: "trivy", result: source.Result{
			Matches: []source.Match{
				match(component, "CVE-2026-1", model.SeverityHigh, "", "DSA-6001-1"),
				match(component, "CVE-2026-2", model.SeverityHigh, "", "DSA-6001-1"),
			},
			Notices: []model.Notice{{Title: "check CVE-2026-1 by hand", Advisories: []string{"CVE-2026-1"}}},
		}}},
		Ignore: []config.Ignore{{ID: "CVE-2026-1", Reason: "not reachable"}},
	}
	result := engine.Scan(context.Background(), inventory.Result{})
	if len(result.Findings) != 1 || result.Findings[0].Advisory.ID != "CVE-2026-2" {
		t.Errorf("ignoring one vulnerability hid another: %+v", result.Findings)
	}
	if len(result.Notices) != 1 {
		t.Error("a finding only a report knows closed a notice")
	}
}

func TestFixesOfLinuxPackagesAreCompared(t *testing.T) {
	t.Parallel()
	library := model.Component{Kind: model.KindOS, Ecosystem: "Debian:12", Name: "glibc", Version: "2.36-9+deb12u3"}
	findings := merge([]source.Match{
		match(library, "CVE-1", model.SeverityLow, "2.36-9+deb12u4"),
		match(library, "CVE-1", model.SeverityLow, "2.36-9+deb12u10"),
		match(library, "CVE-2", model.SeverityHigh, "2.36-9+deb12u7"),
	}, nil)
	if len(findings) != 2 || findings[1].FixedVersion != "2.36-9+deb12u10" {
		t.Fatalf("the fix must satisfy every source: %+v", findings)
	}
	if got := RequiredVersion(findings); got != "2.36-9+deb12u10" {
		t.Errorf("RequiredVersion = %s", got)
	}
}

func TestAnOlderVersionIsNoUpdate(t *testing.T) {
	t.Parallel()
	ui := model.Component{Kind: model.KindPackage, Ecosystem: "npm", Name: "ui", Version: "2.0.5"}
	for fixed, want := range map[string]string{"": "", "1.5.1": "", "2.0.5": "", "2.0.6": "2.0.6"} {
		findings := []model.Finding{{Component: ui, FixedVersion: fixed}}
		if got := RequiredVersion(findings); got != want || HasUpdate(findings[0]) != (want != "") {
			t.Errorf("a fix in %q: the update is %q, want %q", fixed, got, want)
		}
	}
}
