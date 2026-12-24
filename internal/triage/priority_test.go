package triage

import (
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/scan"
)

func TestDecide(t *testing.T) {
	t.Parallel()
	const (
		low, medium, high, critical = model.SeverityLow, model.SeverityMedium, model.SeverityHigh, model.SeverityCritical
		unknown                     = model.SeverityUnknown
	)
	answer := func(verdict Verdict, reach Reach) *Answer { return &Answer{Verdict: verdict, Reach: reach} }
	easy, hard := answer(Affected, ReachEasy), answer(Affected, ReachHard)
	tests := []struct {
		name        string
		rating      model.Severity
		attacked    bool
		development bool
		answer      *Answer
		want        model.Severity
	}{
		{"no answer keeps the rating", medium, false, false, nil, medium},
		{"unsure keeps the rating", critical, false, false, answer(NotSure, ReachUnknown), critical},
		{"nobody rated it", unknown, false, false, nil, high},
		{"nobody rated it, unsure", unknown, false, false, answer(NotSure, ReachUnknown), high},
		{"easy raises medium", medium, false, false, easy, high},
		{"easy raises low a little", low, false, false, easy, medium},
		{"easy keeps high", high, false, false, easy, high},
		{"easy keeps critical", critical, false, false, easy, critical},
		{"easy and unrated", unknown, false, false, easy, high},
		{"hard lowers high", high, false, false, hard, medium},
		{"hard lowers critical", critical, false, false, hard, high},
		{"hard keeps medium", medium, false, false, hard, medium},
		{"hard keeps low", low, false, false, hard, low},
		{"hard and unrated", unknown, false, false, hard, medium},
		{"affected, reach unknown", high, false, false, answer(Affected, ReachUnknown), high},
		{"not affected", critical, false, false, answer(NotAffected, ""), low},
		{"attackers use it", medium, true, false, nil, critical},
		{"attackers use it, hard to reach", medium, true, false, hard, critical},
		{"attackers use it, called not affected", medium, true, false, answer(NotAffected, ""), high},
		{"development only", critical, false, true, nil, low},
		{"development only, attackers use it", low, true, true, nil, high},
		{"development only, attackers use it, called not affected", low, true, true, answer(NotAffected, ""), high},
	}
	for _, tt := range tests {
		finding := model.Finding{Advisory: model.Advisory{Severity: tt.rating}}
		if tt.attacked {
			finding.Advisory.Exploited = &model.Exploited{}
		}
		if tt.development {
			finding.Component.Scope = model.ScopeDevelopment
		}
		if got := Decide(finding, tt.answer); got.Priority != tt.want || got.Why == "" {
			t.Errorf("%s: %s (%s), want %s", tt.name, got.Priority, got.Why, tt.want)
		}
	}
	briefed := model.Finding{Advisory: model.Advisory{Severity: low, Briefing: "https://example.test"}}
	if got := Decide(briefed, nil); got.Priority != critical {
		t.Errorf("a Zero Wire briefing gives %s", got.Priority)
	}
}

func TestSortPutsAttackedFirst(t *testing.T) {
	t.Parallel()
	entry := func(id string, severity model.Severity, epss float64) model.Finding {
		return model.Finding{Component: model.Component{Name: "p"}, Advisory: model.Advisory{ID: id, Severity: severity, EPSS: &model.EPSS{Score: epss}}}
	}
	attacked := entry("attacked", model.SeverityMedium, 0.1)
	attacked.Advisory.Exploited = &model.Exploited{}
	tool := entry("tool", model.SeverityCritical, 0.9)
	tool.Component.Scope = model.ScopeDevelopment
	findings := []model.Finding{
		tool, entry("medium", model.SeverityMedium, 0.9), entry("quiet", model.SeverityHigh, 0.1), entry("likely", model.SeverityHigh, 0.7),
		entry("denied", model.SeverityCritical, 0.9), entry("critical", model.SeverityCritical, 0.9), attacked,
	}
	sortByPriority(findings, []Answer{{Vulnerability: "denied", Package: "p", Verdict: NotAffected}})
	want := []string{"attacked", "critical", "likely", "quiet", "medium", "denied", "tool"}
	for i, finding := range findings {
		if finding.Advisory.ID != want[i] {
			t.Errorf("%d: %s, want %s", i, finding.Advisory.ID, want[i])
		}
	}
}

func TestUrgentNeverDropsAndOnlyRaises(t *testing.T) {
	t.Parallel()
	entry := func(id string, severity model.Severity, fixed string) model.Finding {
		return model.Finding{Component: model.Component{Name: "p"}, Advisory: model.Advisory{ID: id, Severity: severity}, FixedVersion: fixed}
	}
	result := scan.Result{Findings: []model.Finding{
		entry("denied", model.SeverityCritical, "2"), entry("raised", model.SeverityMedium, "2"), entry("quiet", model.SeverityMedium, "2"),
		entry("high", model.SeverityHigh, "2"), entry("raised without a fix", model.SeverityMedium, ""),
	}}
	answers := []Answer{
		{Vulnerability: "denied", Package: "p", Verdict: NotAffected},
		{Vulnerability: "raised", Package: "p", Verdict: Affected, Reach: ReachEasy},
		{Vulnerability: "raised without a fix", Package: "p", Verdict: Affected, Reach: ReachEasy},
		{Vulnerability: "quiet", Package: "p", Verdict: NotSure},
	}
	names := func(findings []model.Finding) string {
		var text strings.Builder
		for _, finding := range findings {
			text.WriteString(finding.Advisory.ID + ";")
		}
		return text.String()
	}
	if got := names(Urgent(result, nil, model.SeverityHigh, true)); got != "denied;high;" {
		t.Errorf("without answers: %s", got)
	}
	if got := names(Urgent(result, answers, model.SeverityHigh, true)); got != "high;raised;denied;" {
		t.Errorf("with answers: %s", got)
	}
	if got := names(Urgent(result, answers, model.SeverityHigh, false)); got != "high;raised;raised without a fix;denied;" {
		t.Errorf("with unfixed ones: %s", got)
	}
}
