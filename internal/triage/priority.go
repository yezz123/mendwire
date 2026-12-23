package triage

import (
	"cmp"
	"slices"

	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/scan"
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
	danger := ""
	switch {
	case finding.Advisory.Exploited != nil:
		danger = "attackers already use it"
	case finding.Advisory.Briefing != "":
		danger = "Cloudflare lists it as an urgent threat"
	}
	development := finding.Component.Scope == model.ScopeDevelopment
	denied := answer != nil && answer.Verdict == NotAffected

	switch {
	case danger != "" && development:
		return Decision{model.SeverityHigh, danger + ", but only development tools have it"}
	case danger != "" && denied:
		return Decision{model.SeverityHigh, danger + ", so a person has to confirm that it does not affect the project"}
	case danger != "":
		return Decision{model.SeverityCritical, danger}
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
		return Decision{rating, "it affects the project, and this is the official rating"}
	default:
		return Decision{rating, "this is the official rating"}
	}
}

// attacked reports whether attackers are known to use the vulnerability.
func attacked(finding model.Finding) bool {
	return finding.Advisory.Exploited != nil || finding.Advisory.Briefing != ""
}

// OnlyInTools reports whether a finding can wait, because only development
// tools have it and attackers are not known to use it.
func OnlyInTools(finding model.Finding) bool {
	return finding.Component.Scope == model.ScopeDevelopment && !attacked(finding)
}

// Compare orders findings with their priorities, the most urgent first: by
// priority, by whether attackers use them, by the chance of attacks, and then
// as in a report.
func Compare(a, b model.Finding, first, second model.Severity) int {
	rank := func(finding model.Finding) int {
		if attacked(finding) {
			return 1
		}
		return 0
	}
	chance := func(finding model.Finding) float64 {
		if finding.Advisory.EPSS == nil {
			return 0
		}
		return finding.Advisory.EPSS.Score
	}
	return cmp.Or(cmp.Compare(second, first), rank(b)-rank(a), cmp.Compare(chance(b), chance(a)), model.CompareFindings(a, b))
}

// Sort puts the most urgent findings first.
func Sort(findings []model.Finding, answers []Answer) {
	type rated struct {
		finding  model.Finding
		priority model.Severity
	}
	all := make([]rated, len(findings))
	for i, finding := range findings {
		all[i] = rated{finding, Decide(finding, Find(answers, finding)).Priority}
	}
	slices.SortStableFunc(all, func(a, b rated) int { return Compare(a.finding, b.finding, a.priority, b.priority) })
	for i := range all {
		findings[i] = all[i].finding
	}
}

// Urgent returns the findings that need action, the most urgent first. These
// are the ones that fail a check, whatever the answers say, and the ones that
// an answer raises to the threshold.
func Urgent(result scan.Result, answers []Answer, threshold model.Severity, ignoreUnfixed bool) []model.Finding {
	urgent := result.Failing(threshold, ignoreUnfixed)
	failing := map[string]bool{}
	key := func(finding model.Finding) string {
		return finding.Component.Key() + "\x00" + finding.Component.Path + "\x00" + finding.Advisory.ID
	}
	for _, finding := range urgent {
		failing[key(finding)] = true
	}
	for _, finding := range result.Findings {
		answer := Find(answers, finding)
		if failing[key(finding)] || answer == nil || answer.Verdict != Affected || finding.FixedVersion == "" && ignoreUnfixed {
			continue
		}
		if Decide(finding, answer).Priority >= threshold {
			urgent = append(urgent, finding)
		}
	}
	Sort(urgent, answers)
	return urgent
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

// Decided is an answer together with what follows from it.
type Decided struct {
	Answer
	Decision
	Finding model.Finding `json:"-"`
}

// Decisions lists the answers with their priorities, the most urgent first.
func Decisions(findings []model.Finding, answers []Answer) []Decided {
	findings = slices.Clone(findings)
	Sort(findings, answers)
	decided := []Decided{}
	seen := map[*Answer]bool{}
	for _, finding := range findings {
		if answer := Find(answers, finding); answer != nil && !seen[answer] {
			seen[answer] = true
			decided = append(decided, Decided{*answer, Decide(finding, answer), finding})
		}
	}
	return decided
}
