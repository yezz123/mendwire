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

// affected is the priority of a vulnerability that affects the project, by how
// easy it is to reach and by its official rating.
var affected = map[Reach]map[model.Severity]model.Severity{
	ReachEasy: {
		model.SeverityCritical: model.SeverityCritical,
		model.SeverityHigh:     model.SeverityHigh,
		model.SeverityMedium:   model.SeverityHigh,
		model.SeverityLow:      model.SeverityMedium,
		model.SeverityUnknown:  model.SeverityHigh,
	},
	ReachHard: {
		model.SeverityCritical: model.SeverityHigh,
		model.SeverityHigh:     model.SeverityMedium,
		model.SeverityMedium:   model.SeverityMedium,
		model.SeverityLow:      model.SeverityLow,
		model.SeverityUnknown:  model.SeverityMedium,
	},
}

// Decide works out how urgent a finding is. The rules are fixed, so a text that
// tricks the agent can change an answer, but not what follows from it. The
// answer may be nil.
func Decide(finding model.Finding, answer *Answer) Decision {
	if answer == nil {
		answer = &Answer{Verdict: NotSure}
	}
	if danger := attacks(finding.Advisory); danger != "" {
		return decideAttacked(finding, answer, danger)
	}
	rating := finding.Advisory.Severity
	switch {
	case finding.Component.Scope == model.ScopeDevelopment:
		return Decision{model.SeverityLow, "only development tools have it"}
	case answer.Verdict == NotAffected:
		return Decision{model.SeverityLow, "it does not seem to affect the project, but nobody has confirmed that yet"}
	case answer.Verdict == Affected && answer.Reach == ReachEasy:
		return Decision{affected[ReachEasy][rating], "it affects the project, and an attacker can reach it"}
	case answer.Verdict == Affected && answer.Reach == ReachHard:
		return Decision{affected[ReachHard][rating], "it affects the project, but it is hard to reach"}
	case rating == model.SeverityUnknown:
		return Decision{model.SeverityHigh, "nobody has rated it yet"}
	case answer.Verdict == Affected:
		return Decision{rating, "it affects the project, and this is the official rating"}
	default:
		return Decision{rating, "this is the official rating"}
	}
}

// decideAttacked is for a vulnerability that attackers already use. Without a
// person's word, an answer never makes it less than high.
func decideAttacked(finding model.Finding, answer *Answer, danger string) Decision {
	switch {
	case finding.Component.Scope == model.ScopeDevelopment:
		return Decision{model.SeverityHigh, danger + ", but only development tools have it"}
	case answer.Verdict == NotAffected:
		return Decision{model.SeverityHigh, danger + ", so a person has to confirm that it does not affect the project"}
	default:
		return Decision{model.SeverityCritical, danger}
	}
}

// attacks says what is known about attacks, or returns "".
func attacks(advisory model.Advisory) string {
	switch {
	case advisory.Exploited != nil:
		return "attackers already use it"
	case advisory.Briefing != "":
		return "Cloudflare lists it as an urgent threat"
	default:
		return ""
	}
}

// Attacked reports whether attackers are known to use the vulnerability.
func Attacked(finding model.Finding) bool { return attacks(finding.Advisory) != "" }

// Pressing reports whether a finding cannot wait for the next month, so that it may
// use the money that is kept for such ones. No answer can change that.
func Pressing(finding model.Finding) bool {
	return Decide(finding, nil).Priority == model.SeverityCritical
}

// OnlyInTools reports whether a finding can wait, because only development
// tools have it and attackers are not known to use it.
func OnlyInTools(finding model.Finding) bool {
	return finding.Component.Scope == model.ScopeDevelopment && !Attacked(finding)
}

// Compare orders findings with their priorities, the most urgent first: by
// priority, by whether attackers use them, by the chance of attacks, and then
// as in a report.
func Compare(a, b model.Finding, first, second model.Severity) int {
	rank := func(finding model.Finding) int {
		if Attacked(finding) {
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

// sortByPriority puts the most urgent findings first.
func sortByPriority(findings []model.Finding, answers []Answer) {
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
	sortByPriority(urgent, answers)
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
	sortByPriority(findings, answers)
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
