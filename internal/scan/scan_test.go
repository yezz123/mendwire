package scan

import (
	"context"
	"errors"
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
