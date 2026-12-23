package model

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestScoreCVSS3(t *testing.T) {
	t.Parallel()
	tests := []struct {
		vector string
		score  float64
		ok     bool
	}{
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, true},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10, true},
		{"CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.1, true},
		{"CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N", 5.4, true},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0, true},
		{"CVSS:3.1/AV:N/AC:L", 0, false},
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 0, false},
		{"", 0, false},
	}
	for _, tt := range tests {
		score, ok := ScoreCVSS3(tt.vector)
		if score != tt.score || ok != tt.ok {
			t.Errorf("ScoreCVSS3(%q) = %v, %v; want %v, %v", tt.vector, score, ok, tt.score, tt.ok)
		}
	}
}

func TestSeverityFromScore(t *testing.T) {
	t.Parallel()
	for score, want := range map[float64]Severity{
		0: SeverityUnknown, 0.1: SeverityLow, 3.9: SeverityLow, 4: SeverityMedium, 6.9: SeverityMedium,
		7: SeverityHigh, 8.9: SeverityHigh, 9: SeverityCritical, 10: SeverityCritical,
	} {
		if got := SeverityFromScore(score); got != want {
			t.Errorf("SeverityFromScore(%v) = %v, want %v", score, got, want)
		}
	}
}

func TestSeverityRoundTrip(t *testing.T) {
	t.Parallel()
	for severity := SeverityUnknown; severity <= SeverityCritical; severity++ {
		encoded, err := json.Marshal(severity)
		if err != nil {
			t.Fatal(err)
		}
		var decoded Severity
		if err := json.Unmarshal(encoded, &decoded); err != nil {
			t.Fatal(err)
		}
		if decoded != severity {
			t.Errorf("%v decoded as %v", severity, decoded)
		}
	}
	if _, err := ParseSeverity("urgent"); err == nil {
		t.Error("an unknown name must be rejected")
	}
	if got, _ := ParseSeverity("MODERATE"); got != SeverityMedium {
		t.Errorf("MODERATE parsed as %v", got)
	}
}

func TestAdvisoryCVEPrefersCVE(t *testing.T) {
	t.Parallel()
	advisory := Advisory{ID: "GHSA-aaaa-bbbb-cccc", Aliases: []string{"PYSEC-2026-1", "CVE-2026-1000"}}
	if got := advisory.CVE(); got != "CVE-2026-1000" {
		t.Errorf("CVE() = %q", got)
	}
	if got := (Advisory{ID: "GHSA-aaaa-bbbb-cccc"}).CVE(); got != "GHSA-aaaa-bbbb-cccc" {
		t.Errorf("CVE() without a CVE = %q", got)
	}
}

func TestPackageName(t *testing.T) {
	t.Parallel()
	tests := []struct{ ecosystem, name, want string }{
		{EcosystemPyPI, "Foo_Bar", "foo-bar"},
		{EcosystemPyPI, "zope.interface", "zope-interface"},
		{EcosystemPyPI, "a-_.b", "a-b"},
		{EcosystemNPM, "lodash.template", "lodash.template"}, // not lodash-template
		{EcosystemGo, "github.com/Masterminds/semver", "github.com/Masterminds/semver"},
	}
	for _, tt := range tests {
		if got := PackageName(tt.ecosystem, tt.name); got != tt.want {
			t.Errorf("PackageName(%s, %s) = %q, want %q", tt.ecosystem, tt.name, got, tt.want)
		}
	}
}

func TestCompareFindingsPutsBriefingsFirst(t *testing.T) {
	t.Parallel()
	findings := []Finding{
		{Advisory: Advisory{ID: "critical", Severity: SeverityCritical}},
		{Advisory: Advisory{ID: "low", Severity: SeverityLow}},
		{Advisory: Advisory{ID: "briefed", Severity: SeverityHigh, Briefing: "https://example.test"}},
	}
	slices.SortFunc(findings, CompareFindings)
	got := []string{findings[0].Advisory.ID, findings[1].Advisory.ID, findings[2].Advisory.ID}
	if want := []string{"briefed", "critical", "low"}; !slices.Equal(got, want) {
		t.Errorf("order = %v, want %v", got, want)
	}
}
