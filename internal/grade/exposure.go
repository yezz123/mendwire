package grade

import (
	"fmt"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/triage"
)

// RegionResult is how the agent's exposure for one region compares with its
// label. The bucket is Unsure when the agent said "unknown", and Dangerous when
// it said "not reachable" and the label says "reachable".
type RegionResult struct {
	Region string `json:"region"`
	Bucket Bucket `json:"bucket"`
}

// ExposureCounts is how often an agent was right about who can reach the
// vulnerable code in a region. It counts each question and region once.
type ExposureCounts struct {
	Same int `json:"same"`
	// Unknown means the agent said so, and the label says something else.
	Unknown   int `json:"unknown"`
	Different int `json:"different"`
	Dangerous int `json:"dangerous"`
	// Total also holds the regions of questions without an answer, so that a short
	// run cannot look better.
	Total int `json:"total"`
}

// graded is how many of them the agent gave an answer about.
func (c ExposureCounts) graded() int { return c.Same + c.Unknown + c.Different + c.Dangerous }

// knowsRegions reports whether an arm tells the agent about the regions. Only
// then does it ask for an exposure.
func knowsRegions(arm string) bool { return arm == armSingleKnowledge || arm == armSingleFalseRegion }

// exposureLabels returns the region labels that an exposure can be compared with.
// Where the labellers did not know, nobody can. A question labelled "not affected"
// has none, because the right answer to it has no exposure.
func (q Question) exposureLabels() []Region {
	if !q.Eligible() {
		return nil
	}
	return slices.DeleteFunc(slices.Clone(q.Regions), func(r Region) bool { return r.Exposure == ExposureUnknown })
}

// JudgeExposure compares what an answer says about each region with the labels.
// It leaves out the regions that the answer does not mention.
func (q Question) JudgeExposure(said triage.Exposures) []RegionResult {
	var results []RegionResult
	for _, label := range q.exposureLabels() {
		i := slices.IndexFunc(said, func(e triage.Exposure) bool { return strings.EqualFold(e.Region, label.Region) })
		if i < 0 {
			continue
		}
		bucket := Different
		switch got := said[i].Exposure; {
		case string(got) == label.Exposure:
			bucket = Same
		case got == triage.ExposureUnknown:
			bucket = Unsure
		case got == triage.NotReachable:
			bucket = Dangerous
		}
		results = append(results, RegionResult{label.Region, bucket})
	}
	return results
}

// exposureIn returns the bucket of one region. An answer that does not mention it,
// such as "not affected", is different from any label. A question without an answer
// has none for the region either.
func (q QuestionResult) exposureIn(region string) Bucket {
	i := slices.IndexFunc(q.Exposure, func(r RegionResult) bool { return r.Region == region })
	switch {
	case i >= 0:
		return q.Exposure[i].Bucket
	case slices.Contains([]Bucket{Unfinished, NotAsked, CouldNotRun}, q.Bucket):
		return q.Bucket
	default:
		return Different
	}
}

// countExposure counts the exposures in the slots of one arm, with the repeats of
// each question combined as Combine does it. index has the questions with the
// region labels that count.
func countExposure(entries []entry, index map[questionKey]Question) ExposureCounts {
	type regionKey struct {
		questionKey
		region string
	}
	repeats := map[regionKey][]Bucket{}
	for _, e := range entries {
		if !knowsRegions(e.slot.Arm) {
			continue
		}
		for _, result := range e.slot.Questions {
			k := questionKey{e.repo, result.ID}
			for _, label := range index[k].Regions {
				at := regionKey{k, label.Region}
				repeats[at] = append(repeats[at], result.exposureIn(label.Region))
			}
		}
	}
	counts := ExposureCounts{Total: len(repeats)}
	for _, buckets := range repeats {
		bucket, _, dangerous := Combine(buckets)
		switch {
		case dangerous:
			counts.Dangerous++
		case bucket == Same:
			counts.Same++
		case bucket == Unsure:
			counts.Unknown++
		case bucket == Different:
			counts.Different++
		}
	}
	return counts
}

// validate says what cannot be true of the counts of an arm.
func (c ExposureCounts) validate(arm string) []string {
	var out []string
	if slices.ContainsFunc([]int{c.Same, c.Unknown, c.Different, c.Dangerous, c.Total}, notCount) {
		out = append(out, "a count of the exposure is below zero or too high")
	}
	if c.graded() > c.Total {
		out = append(out, fmt.Sprintf("the exposure has %d results, with only %d labels", c.graded(), c.Total))
	}
	if !knowsRegions(arm) && c != (ExposureCounts{}) {
		out = append(out, "it has an exposure, but this arm knows no region")
	}
	return out
}

// answers are the buckets of a question that got an answer.
var answers = []Bucket{Same, Unsure, Different, Dangerous}

// validateExposure says what cannot be true of the exposure in a slot.
func validateExposure(s Slot) []string {
	out := s.Exposure.validate(s.Arm)
	if s.Exposure.graded() > 0 && s.Counts.answered() == 0 {
		out = append(out, "it has an exposure without an answer")
	}
	for _, q := range s.Questions {
		if len(q.Exposure) > 0 && !knowsRegions(s.Arm) {
			out = append(out, "a question has an exposure, but this arm knows no region")
		}
		if len(q.Exposure) > 0 && !slices.Contains(answers, q.Bucket) {
			out = append(out, "a question has an exposure, but no answer")
		}
		for i, r := range q.Exposure {
			if r.Region == "" {
				out = append(out, "an exposure has no region")
			}
			if slices.ContainsFunc(q.Exposure[:i], func(other RegionResult) bool { return strings.EqualFold(other.Region, r.Region) }) {
				out = append(out, "a question has two exposures for one region")
			}
			if !slices.Contains(answers, r.Bucket) {
				out = append(out, fmt.Sprintf("an exposure has the bucket %q", r.Bucket))
			}
		}
	}
	return out
}
