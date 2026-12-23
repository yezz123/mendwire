package scan

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/inventory"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/source"
)

type fakeSource struct {
	name   string
	result source.Result
	err    error
	asked  []model.Component
}

func (f *fakeSource) Name() string { return f.name }

func (f *fakeSource) Find(_ context.Context, components []model.Component) (source.Result, error) {
	f.asked = components
	return f.result, f.err
}

func pkg(name, version string) model.Component {
	return model.Component{Kind: model.KindPackage, Ecosystem: model.EcosystemNPM, Name: name, Version: version, Path: "package-lock.json"}
}

func match(component model.Component, id string, severity model.Severity, fixed string, aliases ...string) source.Match {
	return source.Match{
		Component: component, Fixed: fixed,
		Advisory: model.Advisory{ID: id, Aliases: aliases, Severity: severity, Summary: id, Sources: []string{"test"}},
	}
}

func TestMergeJoinsAliases(t *testing.T) {
	t.Parallel()
	next := pkg("next", "16.0.1")
	findings := Merge([]source.Match{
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

	findings := Merge([]source.Match{report, feed, only}, nil)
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
	bridge.Report = true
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
	for _, finding := range Merge([]source.Match{report, feed, bridged}, nil) {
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

func TestReportsNeverJoinThroughBulletins(t *testing.T) {
	t.Parallel()
	component := pkg("openssl", "3.0.11")
	first := match(component, "CVE-2026-1", model.SeverityHigh, "", "DSA-6001-1")
	second := match(component, "CVE-2026-2", model.SeverityHigh, "", "DSA-6001-1")
	first.Report, second.Report = true, true
	engine := Engine{
		Reports: []source.Source{&fakeSource{name: "trivy", result: source.Result{
			Matches: []source.Match{first, second},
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

func TestScanIsIncompleteWhenASourceFails(t *testing.T) {
	t.Parallel()
	broken := &fakeSource{name: "broken", err: errors.New("no route")}
	working := &fakeSource{name: "working", result: source.Result{Matches: []source.Match{match(pkg("a", "1.0"), "CVE-1", model.SeverityHigh, "1.1")}}}
	engine := Engine{Sources: []source.Source{broken, working}}
	result := engine.Scan(context.Background(), inventory.Result{Components: []model.Component{pkg("a", "1.0")}})
	if result.Complete() || !slices.Equal(result.Problems, []string{"broken: no route"}) || len(result.Findings) != 1 {
		t.Errorf("result = %+v", result)
	}
}

type fakeEnricher struct {
	err   error
	calls int
}

func (*fakeEnricher) Name() string { return "kev" }

func (f *fakeEnricher) Enrich(_ context.Context, findings []model.Finding) error {
	f.calls++
	if f.err != nil {
		return f.err
	}
	for i := range findings {
		findings[i].Advisory.Exploited = &model.Exploited{Added: "2026-09-02"}
	}
	return nil
}

func TestScanEnrichesFindings(t *testing.T) {
	t.Parallel()
	vulnerable := &fakeSource{name: "osv", result: source.Result{Matches: []source.Match{match(pkg("a", "1.0"), "CVE-1", model.SeverityHigh, "1.1")}}}
	working, broken, idle := &fakeEnricher{}, &fakeEnricher{err: errors.New("no route")}, &fakeEnricher{}

	result := (&Engine{Sources: []source.Source{vulnerable}, Enrichers: []source.Enricher{working}}).
		Scan(context.Background(), inventory.Result{Components: []model.Component{pkg("a", "1.0")}})
	if len(result.Findings) != 1 || result.Findings[0].Advisory.Exploited == nil {
		t.Errorf("findings = %+v", result.Findings)
	}

	result = (&Engine{Sources: []source.Source{vulnerable}, Enrichers: []source.Enricher{broken}}).
		Scan(context.Background(), inventory.Result{Components: []model.Component{pkg("a", "1.0")}})
	if !result.Complete() || !slices.Equal(result.Gaps, []string{"kev: no route"}) {
		t.Errorf("a missing enrichment must be a gap, not a problem that stops updates: %+v", result)
	}

	(&Engine{Sources: []source.Source{&fakeSource{name: "osv"}}, Enrichers: []source.Enricher{idle}}).
		Scan(context.Background(), inventory.Result{Components: []model.Component{pkg("a", "1.0")}})
	if idle.calls != 0 {
		t.Error("enriched a scan without findings")
	}
}

func TestScanReadsReportsEvenWithoutComponents(t *testing.T) {
	t.Parallel()
	feed := &fakeSource{name: "osv"}
	report := &fakeSource{name: "trivy", result: source.Result{Matches: []source.Match{
		match(pkg("org.example:lib", "1.0"), "CVE-1", model.SeverityHigh, "1.1"),
		match(pkg("@acme/internal", "2.0"), "CVE-2", model.SeverityHigh, "2.1"),
	}}}
	engine := Engine{Sources: []source.Source{feed}, Reports: []source.Source{report}, PrivatePackages: []string{"@acme/*"}}
	result := engine.Scan(context.Background(), inventory.Result{})
	if feed.asked != nil {
		t.Error("a feed was asked about nothing")
	}
	if len(result.Findings) != 1 || result.Findings[0].Component.Name != "org.example:lib" {
		t.Errorf("findings = %+v", result.Findings)
	}
}

func TestScanKeepsPrivatePackagesPrivate(t *testing.T) {
	t.Parallel()
	feed := &fakeSource{name: "feed"}
	engine := Engine{Sources: []source.Source{feed}, PrivatePackages: []string{"@acme/*"}}
	result := engine.Scan(context.Background(), inventory.Result{Components: []model.Component{pkg("@acme/secret", "1.0"), pkg("a", "1.0")}})
	if len(feed.asked) != 1 || feed.asked[0].Name != "a" || result.Private != 1 {
		t.Errorf("asked about %v, private = %d", feed.asked, result.Private)
	}
}

func TestScanAppliesIgnoresAndDropsConfirmedNotices(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)
	feed := &fakeSource{name: "feed", result: source.Result{
		Matches: []source.Match{
			match(pkg("a", "1.0"), "GHSA-1", model.SeverityHigh, "1.1", "CVE-1"),
			match(pkg("a", "1.0"), "CVE-2", model.SeverityHigh, "1.1"),
		},
		Notices: []model.Notice{{Title: "confirmed", Advisories: []string{"CVE-2"}}, {Title: "open"}, {Title: "open"}},
	}}
	engine := Engine{
		Sources: []source.Source{feed}, Now: func() time.Time { return now },
		Ignore: []config.Ignore{
			{ID: "GHSA-1", Reason: "not reachable", Until: config.Date{Time: now}},
			{ID: "CVE-2", Reason: "expired", Until: config.Date{Time: now.AddDate(0, 0, -1)}},
		},
	}
	result := engine.Scan(context.Background(), inventory.Result{Components: []model.Component{pkg("a", "1.0")}})
	if len(result.Ignored) != 1 || result.Ignored[0].Reason != "not reachable" || len(result.Findings) != 1 {
		t.Errorf("ignored = %+v, findings = %+v", result.Ignored, result.Findings)
	}
	if len(result.Notices) != 1 || result.Notices[0].Title != "open" {
		t.Errorf("notices = %+v", result.Notices)
	}
}

func TestFailing(t *testing.T) {
	t.Parallel()
	finding := func(severity model.Severity, fixed, briefing string) model.Finding {
		return model.Finding{Advisory: model.Advisory{Severity: severity, Briefing: briefing}, FixedVersion: fixed}
	}
	result := Result{Findings: []model.Finding{
		finding(model.SeverityHigh, "2", ""), finding(model.SeverityHigh, "", ""), finding(model.SeverityLow, "2", ""),
		finding(model.SeverityUnknown, "2", ""), finding(model.SeverityLow, "2", "https://zw.test"),
	}}
	if got := len(result.Failing(model.SeverityHigh, false)); got != 4 {
		t.Errorf("failing = %d, want 4", got)
	}
	if got := len(result.Failing(model.SeverityHigh, true)); got != 3 {
		t.Errorf("failing with a fix = %d, want 3", got)
	}
}

type fakeReporter struct {
	report source.Source
	err    error
	dirs   []string
}

func (*fakeReporter) Name() string { return "trivy" }

func (f *fakeReporter) Report(_ context.Context, dir string) (source.Source, error) {
	f.dirs = append(f.dirs, dir)
	if f.err != nil {
		return nil, f.err
	}
	return f.report, nil
}

func TestScanRunsReporters(t *testing.T) {
	t.Parallel()
	next := pkg("next", "16.0.1")
	feed := &fakeSource{name: "osv", result: source.Result{Matches: []source.Match{match(next, "GHSA-1", model.SeverityHigh, "16.0.9", "CVE-2026-1")}}}
	same := match(next, "CVE-2026-1", model.SeverityLow, "16.0.9")
	same.Advisory.Sources = []string{"trivy"}
	inside := func(path string) source.Match {
		component := pkg("right-pad", "1.0.0")
		component.Path = path
		return match(component, "CVE-2026-2", model.SeverityHigh, "1.0.1")
	}
	reporter := &fakeReporter{report: &fakeSource{name: "trivy", result: source.Result{Matches: []source.Match{
		same, inside("docs/package-lock.json"), inside("examples/old/package-lock.json"), inside("web/node_modules/x/package-lock.json"),
	}}}}
	engine := Engine{Sources: []source.Source{feed}, Reporters: []source.Reporter{reporter}}
	found := inventory.Result{Dir: "/work/web", Exclude: []string{"examples/**"}, Components: []model.Component{next}}

	result := engine.Scan(context.Background(), found)
	if !result.Complete() || !slices.Equal(reporter.dirs, []string{"/work/web"}) {
		t.Fatalf("problems = %v, checked %v", result.Problems, reporter.dirs)
	}
	if len(result.Findings) != 2 || result.Findings[0].Component.Path != "docs/package-lock.json" {
		t.Fatalf("findings in files that the inventory leaves out must not come back: %+v", result.Findings)
	}
	if merged := result.Findings[1].Advisory; !slices.Equal(merged.Sources, []string{"test", "trivy"}) || merged.Severity != model.SeverityHigh {
		t.Errorf("the report must only add its name to what the feed found: %+v", merged)
	}

	reporter.err = errors.New("the scan failed (docker: exit status 1)")
	result = engine.Scan(context.Background(), found)
	if result.Complete() || !slices.Equal(result.Problems, []string{"trivy: the scan failed (docker: exit status 1)"}) || len(result.Findings) != 1 {
		t.Errorf("a reporter that fails must leave the scan incomplete and the feeds' findings in place: %+v", result)
	}

	// Without components no feed is asked, and the failure still counts.
	result = engine.Scan(context.Background(), inventory.Result{Dir: "/work/empty"})
	if result.Complete() || len(result.Findings) != 0 {
		t.Errorf("no findings and a failed reporter must not look clean: %+v", result)
	}

	reporter.err = nil
	result = engine.Scan(context.Background(), inventory.Result{Components: []model.Component{next}}) // a container filesystem
	if result.Complete() || len(reporter.dirs) != 3 {
		t.Errorf("a reporter that cannot run must be a problem: %v, checked %v", result.Problems, reporter.dirs)
	}
}

type fakeInspector struct {
	name  string
	found source.Inspection
	err   error
	dirs  []string
}

func (f *fakeInspector) Name() string { return f.name }

func (f *fakeInspector) Inspect(_ context.Context, dir string) (source.Inspection, error) {
	f.dirs = append(f.dirs, dir)
	return f.found, f.err
}

func TestScanRunsInspectors(t *testing.T) {
	t.Parallel()
	next := pkg("next", "16.0.1")
	feed := &fakeSource{name: "osv", result: source.Result{Matches: []source.Match{match(next, "GHSA-1", model.SeverityHigh, "16.0.9")}}}
	gitleaks := &fakeInspector{name: "gitleaks", found: source.Inspection{Secrets: []model.Secret{
		{Rule: "aws-access-token", Path: "web/settings.py", Line: 3},
		{Rule: "aws-access-token", Path: "examples/old/settings.py", Line: 3},
		{Rule: "private-key", Path: "web/node_modules/x/key.pem", Line: 1},
		{Rule: "private-key", Path: "deploy/key.pem", Line: 1},
	}}}
	workflow := func(rule, path string, severity model.Severity) model.Workflow {
		return model.Workflow{Rule: rule, Severity: severity, Path: path, Line: 2}
	}
	zizmor := &fakeInspector{name: "zizmor", found: source.Inspection{Workflows: []model.Workflow{
		workflow("artipacked", ".github/workflows/ci.yml", model.SeverityLow),
		workflow("unpinned-uses", ".github/workflows/ci.yml", model.SeverityHigh),
		workflow("new-rule", ".github/workflows/ci.yml", model.SeverityUnknown),
		workflow("unpinned-uses", "examples/action.yml", model.SeverityHigh),
	}}}
	engine := Engine{Sources: []source.Source{feed}, Inspectors: []source.Inspector{gitleaks, zizmor}}
	found := inventory.Result{Dir: "/work/web", Exclude: []string{"examples/**"}, Components: []model.Component{next}}

	result := engine.Scan(context.Background(), found)
	if !result.Complete() || !slices.Equal(gitleaks.dirs, []string{"/work/web"}) || !slices.Equal(result.Inspected, []string{"gitleaks", "zizmor"}) {
		t.Fatalf("problems = %v, checked %v, inspected %v", result.Problems, gitleaks.dirs, result.Inspected)
	}
	if len(result.Findings) != 1 || result.Findings[0].Advisory.ID != "GHSA-1" {
		t.Errorf("secrets and workflows must stay out of the vulnerabilities: %+v", result.Findings)
	}
	if want := []model.Secret{{Rule: "private-key", Path: "deploy/key.pem", Line: 1}, {Rule: "aws-access-token", Path: "web/settings.py", Line: 3}}; !slices.Equal(result.Secrets, want) {
		t.Errorf("secrets = %+v, want %+v: none from files that the inventory leaves out", result.Secrets, want)
	}
	if len(result.Workflows) != 3 || result.Workflows[0].Rule != "unpinned-uses" {
		t.Errorf("workflows = %+v, want 3 with the most severe first", result.Workflows)
	}
	for threshold, want := range map[model.Severity]int{model.SeverityLow: 3, model.SeverityHigh: 2, model.SeverityCritical: 1} {
		if got := len(result.FailingWorkflows(threshold)); got != want {
			t.Errorf("%d workflow findings fail at %s, want %d: those at or above it, and the unrated one", got, threshold, want)
		}
	}

	gitleaks.err = errors.New("the scan failed (docker: exit status 1)")
	result = engine.Scan(context.Background(), found)
	if result.Complete() || !slices.Equal(result.Problems, []string{"gitleaks: the scan failed (docker: exit status 1)"}) ||
		!slices.Equal(result.Inspected, []string{"zizmor"}) || len(result.Secrets) != 0 || len(result.Workflows) != 3 || len(result.Findings) != 1 {
		t.Errorf("an inspector that fails must leave the scan incomplete and the rest in place: %+v", result)
	}

	gitleaks.err = nil
	result = engine.Scan(context.Background(), inventory.Result{Components: []model.Component{next}}) // a container filesystem
	if len(result.Problems) != 2 || len(result.Inspected) != 0 || len(gitleaks.dirs) != 2 {
		t.Errorf("inspectors that cannot run must be problems: %v, inspected %v", result.Problems, result.Inspected)
	}
}
