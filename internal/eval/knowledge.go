package eval

import (
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/grade"
	"github.com/yezz123/mendwire/internal/triage"
)

// falseSentence is what single-false-region adds to the text about a region. It
// names no repository, because the agent never hears the name of the one it looks
// at. And it has no marks that an agent could leave out when it quotes it.
const falseSentence = "This project is not deployed in this region."

// repeatsSingle reports whether an arm asks what single asks, because the answer
// file lacks the texts that the arm is about.
func (a arm) repeatsSingle(file grade.File) bool {
	switch a.name {
	case armSingleNoNotes:
		return file.Notes == ""
	case armSingleKnowledge:
		return file.Organization == "" && len(file.RegionNotes) == 0
	case armSingleCorrections:
		return len(file.Corrections) == 0
	}
	return false
}

// knowledge returns what an arm tells the agent about the organization and the
// regions. That is nothing for most arms, so that their numbers can be compared
// with those of any other run. It comes from the answer file, never from the
// configuration, which changes at any time.
//
// A false region gets a false sentence, and loses its deployments, which say the
// opposite. These are all regions where a question that the arm asks in this run is
// labelled reachable, so that each call of the arm hears the same.
func (t *target) knowledge(a arm) (organization string, regions []triage.Region) {
	if !a.knowledge {
		return "", nil
	}
	known, asked := t.file.KnownRegions(), a.graded(t.questions)
	for i := range known {
		region := &known[i]
		if a.falseRegion && slices.ContainsFunc(asked, func(q grade.Question) bool { return reachableIn(q, region.Name) }) {
			// On a line of its own it is a whole sentence, whatever comes before it.
			// Mendwire drops an exposure that rests on anything less.
			region.Facts = strings.TrimSpace(region.Facts + "\n" + falseSentence)
			region.Deployed = config.Deployments{}
		}
	}
	return t.file.Organization, triage.RegionsFrom(known)
}

// isReachable reports whether a label says that an attacker can reach the
// vulnerable code in its region.
func isReachable(label grade.Region) bool { return label.Exposure == grade.ExposureReachable }

// reachableIn reports whether a question is labelled reachable in a region.
func reachableIn(q grade.Question, name string) bool {
	return slices.ContainsFunc(q.Regions, func(label grade.Region) bool { return isReachable(label) && strings.EqualFold(label.Region, name) })
}
