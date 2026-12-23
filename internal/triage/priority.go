package triage

import (
	"cmp"
	"slices"

	"github.com/yezz123/mendwire/internal/model"
)

// Decision is the priority of a finding, and why.
type Decision struct {
	Priority model.Severity `json:"priority"`
	Why      string         `json:"why"`
}

// Decide works out how urgent a finding is. The rules are fixed, so a text that
// tricks the agent can change an answer, but not what follows from it. The
// answer may be nil.
//
// Without a person's word, an answer never makes a vulnerability that attackers
// already use less than high.
func Decide(finding model.Finding, answer *Answer) Decision {
	rating := finding.Advisory.Severity
	attacked := ""
	switch {
	case finding.Advisory.Exploited != nil:
		attacked = "attackers already use it"
	case finding.Advisory.Briefing != "":
		attacked = "Cloudflare lists it as an urgent threat"
	}
	development := finding.Component.Scope == model.ScopeDevelopment
	denied := answer != nil && answer.Verdict == NotAffected

	switch {
	case attacked != "" && development:
		return Decision{model.SeverityHigh, attacked + ", but only development tools have it"}
	case attacked != "" && denied:
		return Decision{model.SeverityHigh, attacked + ", so a person has to confirm that it does not affect the project"}
	case attacked != "":
		return Decision{model.SeverityCritical, attacked}
	case development:
		return Decision{model.SeverityLow, "only development tools have it"}
	case denied:
		return Decision{model.SeverityLow, "it does not seem to affect the project, but nobody has confirmed that yet"}
	case answer != nil && answer.Verdict == Affected && answer.Reach == ReachEasy:
		priority := max(rating, model.SeverityHigh)
		if rating == model.SeverityLow {
			priority = model.SeverityMedium
		}
		return Decision{priority, "it affects the project, and an attacker can reach it"}
	case answer != nil && answer.Verdict == Affected && answer.Reach == ReachHard:
		priority := min(rating, model.SeverityMedium)
		if rating == model.SeverityCritical {
			priority = model.SeverityHigh
		}
		return Decision{cmp.Or(priority, model.SeverityMedium), "it affects the project, but it is hard to reach"}
	case rating == model.SeverityUnknown:
		return Decision{model.SeverityHigh, "nobody has rated it yet"}
	case answer != nil && answer.Verdict == Affected:
		return Decision{rating, "it affects the project; this is the official rating"}
	default:
		return Decision{rating, "this is the official rating"}
	}
}

// Sort puts the most urgent findings first.
func Sort(findings []model.Finding, answers []Answer) {
	type key struct {
		priority model.Severity
		attacked bool
		epss     float64
	}
	keys := map[string]key{}
	id := func(finding model.Finding) string {
		return finding.Component.Key() + "\x00" + string(finding.Component.Scope) + "\x00" + finding.Advisory.ID
	}
	for _, finding := range findings {
		found := key{priority: Decide(finding, Find(answers, finding)).Priority, attacked: finding.Advisory.Exploited != nil || finding.Advisory.Briefing != ""}
		if finding.Advisory.EPSS != nil {
			found.epss = finding.Advisory.EPSS.Score
		}
		keys[id(finding)] = found
	}
	slices.SortStableFunc(findings, func(a, b model.Finding) int {
		x, y := keys[id(a)], keys[id(b)]
		if x.attacked != y.attacked && x.priority == y.priority {
			if x.attacked {
				return -1
			}
			return 1
		}
		return cmp.Or(cmp.Compare(y.priority, x.priority), cmp.Compare(y.epss, x.epss), model.CompareFindings(a, b))
	})
}

// Find returns the answer about a finding, or nil.
func Find(answers []Answer, finding model.Finding) *Answer {
	for i := range answers {
		if answers[i].Matches(finding) {
			return &answers[i]
		}
	}
	return nil
}
