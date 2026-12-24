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
	err     error
	decides bool
	calls   int
}

func (*fakeEnricher) Name() string { return "kev" }

func (f *fakeEnricher) Decides() bool { return f.decides }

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

func TestScanIsUndecidedWhenADecidingEnricherFails(t *testing.T) {
	t.Parallel()
	vulnerable := &fakeSource{name: "osv", result: source.Result{Matches: []source.Match{match(pkg("a", "1.0"), "CVE-1", model.SeverityLow, "1.1")}}}
	engine := Engine{Sources: []source.Source{vulnerable}, Enrichers: []source.Enricher{&fakeEnricher{err: errors.New("no route"), decides: true}}}
	found := inventory.Result{Components: []model.Component{pkg("a", "1.0")}}

	result := engine.Scan(context.Background(), found)
	if result.Decided() || !slices.Equal(result.Undecided, []string{"kev: no route"}) || !slices.Equal(result.Gaps, result.Undecided) {
		t.Errorf("a check cannot pass without the list: %+v", result)
	}
	if !result.Complete() || len(result.Problems) != 0 {
		t.Errorf("the findings are complete, so updates must go ahead: %+v", result)
	}

	engine.Ignore = []config.Ignore{{ID: "CVE-1", Reason: "not reachable"}}
	result = engine.Scan(context.Background(), found)
	if !result.Decided() || len(result.Gaps) != 1 || len(result.Ignored) != 1 {
		t.Errorf("no finding is left that the list could make count: %+v", result)
	}
}

func TestAGapMattersOnlyWhenSomethingCanCount(t *testing.T) {
	t.Parallel()
	gap := []string{"kev: no route"}
	for _, tt := range []struct {
		fixed         string
		ignoreUnfixed bool
		want          []string
	}{
		{"1.1", false, gap}, {"1.1", true, gap}, {"", false, gap}, {"", true, nil},
	} {
		result := Result{Undecided: gap, Findings: []model.Finding{{FixedVersion: tt.fixed, Advisory: model.Advisory{Severity: model.SeverityLow}}}}
		if got := result.Unsure(tt.ignoreUnfixed); !slices.Equal(got, tt.want) {
			t.Errorf("fixed in %q, ignore_unfixed %t: %q, want %q", tt.fixed, tt.ignoreUnfixed, got, tt.want)
		}
	}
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
	if !result.Complete() || !result.Decided() || !slices.Equal(result.Gaps, []string{"kev: no route"}) {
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
	if len(result.Findings) != 1 || result.Findings[0].Component.Name != "org.example:lib" || result.Components != 0 || result.Reports != 1 {
		t.Errorf("result = %+v", result)
	}
}

// Nobody can say anything about an image such as node:26.
func TestScanCountsOnlyWhatItChecked(t *testing.T) {
	t.Parallel()
	floating := model.Component{Kind: model.KindRuntime, Ecosystem: model.EcosystemRuntime, Name: "node", Version: "26", Path: "Dockerfile", Floating: true}
	engine := Engine{Sources: []source.Source{&fakeSource{name: "feed"}}}
	result := engine.Scan(context.Background(), inventory.Result{Components: []model.Component{floating, pkg("a", "1.0")}})
	if result.Components != 1 || len(result.Found) != 2 {
		t.Errorf("%d components checked of %d", result.Components, len(result.Found))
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

// People write Python names in many ways, and the inventory in one. A pattern
// that is missed here sends a private name to strangers.
func TestScanKeepsPrivatePythonPackagesPrivate(t *testing.T) {
	t.Parallel()
	private := model.Component{Kind: model.KindPackage, Ecosystem: model.EcosystemPyPI, Name: "acme-billing", Version: "1.4.0"}
	public := model.Component{Kind: model.KindPackage, Ecosystem: model.EcosystemPyPI, Name: "idna", Version: "3.0"}
	for _, pattern := range []string{"acme-billing", "acme_billing", "Acme.Billing", "acme_*", "Acme-*"} {
		feed := &fakeSource{name: "feed"}
		report := &fakeSource{name: "trivy", result: source.Result{Matches: []source.Match{match(private, "CVE-1", model.SeverityHigh, "1.5")}}}
		engine := Engine{Sources: []source.Source{feed}, Reports: []source.Source{report}, PrivatePackages: []string{pattern}}
		result := engine.Scan(context.Background(), inventory.Result{Components: []model.Component{private, public}})
		if !slices.Equal(feed.asked, []model.Component{public}) || result.Private != 1 || len(result.Findings) != 0 {
			t.Errorf("%s: asked about %v, private = %d, findings = %v", pattern, feed.asked, result.Private, result.Findings)
		}
	}
}

func TestScanAppliesIgnoresAndDropsConfirmedNotices(t *testing.T) {
	t.Parallel()
	today := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)
	clock := today
	feed := &fakeSource{name: "feed", result: source.Result{
		Matches: []source.Match{
			match(pkg("a", "1.0"), "GHSA-1", model.SeverityHigh, "1.1", "CVE-1"),
			match(pkg("a", "1.0"), "CVE-2", model.SeverityHigh, "1.1"),
		},
		Notices: []model.Notice{{Title: "confirmed", Advisories: []string{"CVE-2"}}, {Title: "open"}, {Title: "open"}},
	}}
	engine := Engine{
		Sources: []source.Source{feed},
		Now: func() time.Time { // midnight passes while the scan runs
			defer func() { clock = clock.AddDate(0, 0, 1) }()
			return clock
		},
		Ignore: []config.Ignore{
			{ID: "GHSA-1", Reason: "not reachable", Until: config.Date{Time: today}},
			{ID: "CVE-2", Reason: "expired", Until: config.Date{Time: today.AddDate(0, 0, -1)}},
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

func TestWithoutIsUndecidedOnlyWhileSomethingIsNew(t *testing.T) {
	t.Parallel()
	gap := []string{"cisa-kev: down"}
	found := func(ids ...string) Result {
		result := Result{Gaps: gap, Undecided: gap}
		for _, id := range ids {
			result.Findings = append(result.Findings, model.Finding{Advisory: model.Advisory{ID: id}, Component: pkg("a", "1.0")})
		}
		return result
	}
	if got := found("CVE-1").Without(found("CVE-1")); !got.Decided() || !slices.Equal(got.Gaps, gap) {
		t.Errorf("nothing new is left that the list could make count: %+v", got)
	}
	if got := found("CVE-1", "CVE-2").Without(found("CVE-1")); got.Decided() {
		t.Errorf("the new finding could be on the list: %+v", got)
	}
}

func TestWithout(t *testing.T) {
	t.Parallel()
	finding := func(id, name, version, path string) model.Finding {
		return model.Finding{Advisory: model.Advisory{ID: id}, Component: model.Component{Ecosystem: "npm", Name: name, Version: version, Path: path}}
	}
	older := Result{Findings: []model.Finding{finding("CVE-1", "a", "1", "package-lock.json"), finding("CVE-2", "gone", "1", "package-lock.json")}, Problems: []string{"osv: down"}}
	now := Result{Findings: []model.Finding{
		finding("CVE-1", "a", "2", "web/package-lock.json"), // still there, only elsewhere
		finding("CVE-3", "a", "2", "package-lock.json"), finding("CVE-1", "b", "1", "package-lock.json"),
	}}
	renamed := finding("CVE-4", "c", "2", "package-lock.json") // another source found it, under a name of its own
	renamed.Advisory.Aliases = []string{"GHSA-4"}
	older.Findings, now.Findings = append(older.Findings, finding("GHSA-4", "c", "1", "package-lock.json")), append(now.Findings, renamed)
	got := now.Without(older)
	if len(got.Findings) != 2 || got.Findings[0].Advisory.ID != "CVE-3" || got.Findings[1].Component.Name != "b" || got.Known != 2 {
		t.Errorf("got %d known and %+v", got.Known, got.Findings)
	}
	if got.Complete() || got.Problems[0] != "baseline: osv: down" {
		t.Errorf("problems of the older version are lost: %v", got.Problems)
	}
	if len(now.Findings) != 4 || now.Findings[0].Advisory.ID != "CVE-1" {
		t.Error("the result itself was changed")
	}
	// Nothing can be known already when nothing was found.
	if got := (Result{Problems: []string{"npm: down"}}).Without(older); !slices.Equal(got.Problems, []string{"npm: down"}) {
		t.Errorf("problems = %q, want only its own", got.Problems)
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
	used := finding(model.SeverityLow, "", "")
	used.Advisory.Exploited = &model.Exploited{}
	result.Findings = []model.Finding{used}
	if all, fixable := len(result.Failing(model.SeverityHigh, false)), len(result.Failing(model.SeverityHigh, true)); all != 1 || fixable != 0 {
		t.Errorf("attackers use it, and it has no fix: failing = %d, with a fix = %d", all, fixable)
	}
}
