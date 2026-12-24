package triage

import (
	"encoding/json"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/yezz123/mendwire/internal/report"
)

// Exposed says whether an attacker can reach the vulnerable code in a region.
type Exposed string

// What an exposure can be.
const (
	Reachable       Exposed = "reachable"
	NotReachable    Exposed = "not reachable"
	ExposureUnknown Exposed = "unknown"
)

// Exposure is what an answer says about one region. It informs people, and
// changes no verdict, reach or priority.
type Exposure struct {
	Region   string  `json:"region"`
	Exposure Exposed `json:"exposure"`
	// Because is the ID of a deployment in the region, or a sentence from the
	// region's text.
	Because string `json:"because,omitempty"`
}

// String describes the exposure for people. The text in it comes from outside.
func (e Exposure) String() string {
	text := e.Region + ": " + string(e.Exposure)
	if e.Because != "" {
		text += " (" + e.Because + ")"
	}
	return text
}

// Exposures has one entry for each region of a project.
type Exposures []Exposure

// UnmarshalJSON leaves out what it cannot read. A wrong exposure must not cost
// the answer around it, or the whole file that the answer is saved in.
func (e *Exposures) UnmarshalJSON(data []byte) error {
	*e = nil
	var entries []json.RawMessage
	_ = json.Unmarshal(data, &entries) // without a list, there are no entries
	for _, entry := range entries {
		var one Exposure
		if json.Unmarshal(entry, &one) == nil {
			*e = append(*e, one)
		}
	}
	return nil
}

const (
	minBecause = 20  // characters of a sentence; fewer could be in any text
	maxBecause = 200 // characters that an issue shows
)

// CheckedExposure returns what holds of the exposure, with one entry for each
// region. Everything else is unknown. It is also used on answers that were saved,
// because somebody could have changed them. The regions are those from RegionsOf.
func (a Answer) CheckedExposure(regions []Region) Exposures {
	if a.Verdict == NotAffected { // there is nothing to reach
		return nil
	}
	var checked Exposures
	for _, region := range regions {
		found := Exposure{Region: region.Name, Exposure: ExposureUnknown}
		// The first entry counts. A second one could contradict it.
		index := slices.IndexFunc(a.Exposure, func(e Exposure) bool { return strings.EqualFold(strings.TrimSpace(e.Region), region.Name) })
		if index >= 0 {
			if because, holds := region.supports(a.Exposure[index]); holds {
				found.Exposure, found.Because = a.Exposure[index].Exposure, because
			}
		}
		checked = append(checked, found)
	}
	return checked
}

// supports looks up why an exposure should hold, and returns that in the words of
// the configuration.
func (r Region) supports(said Exposure) (because string, holds bool) {
	if said.Exposure != Reachable && said.Exposure != NotReachable {
		return "", false
	}
	because = tidy(said.Because)
	for _, entry := range r.Deployments {
		if strings.EqualFold(entry.ID, because) {
			return entry.ID, said.Exposure == Reachable && entry.isPublic(true) || said.Exposure == NotReachable && r.private()
		}
	}
	if said.Exposure == NotReachable && slices.ContainsFunc(r.Deployments, func(entry Deployment) bool { return entry.isPublic(true) }) {
		return "", false // the list says the opposite of the sentence
	}
	because = r.sentence(because)
	return because, r.saysEnough(because)
}

// private reports whether people wrote about everything that runs there that
// nobody outside can reach it. One entry is not enough, because an attacker takes
// the open one, and that can be a test system.
func (r Region) private() bool {
	return !slices.ContainsFunc(r.Deployments, func(entry Deployment) bool { return !entry.isPublic(false) })
}

// isPublic reports whether people wrote this about an entry. When nobody knows,
// they wrote neither.
func (d Deployment) isPublic(public bool) bool { return d.Public != nil && *d.Public == public }

// sentence looks up whole sentences or lines in the text of a region, and returns
// an empty text when they are not there. A part of a sentence can say the opposite
// of the whole. A text that is too long for an issue ends with a mark, and is found
// again with it.
func (r Region) sentence(because string) string {
	text, begins := borders(r.Text)
	because = strings.TrimSuffix(because, ".") // the one mark that changes nothing
	length := utf8.RuneCountInString(because)
	for _, begin := range begins {
		rest := string(text[begin:min(begin+maxBecause+1, len(text))])
		if cut := report.Shorten(rest, maxBecause); strings.EqualFold(cut, because) {
			return cut
		}
		end := begin + length
		if end > len(text) || !strings.EqualFold(string(text[begin:end]), because) {
			continue
		}
		if end < len(text) && text[end] == '.' {
			end++
		}
		if end == len(text) || slices.Contains(begins, end+1) { // after one space
			return report.Shorten(string(text[begin:end]), maxBecause)
		}
	}
	return ""
}

// saysEnough reports whether a text is more than a few words, or than the IDs of
// deployments. Those count only by what the list says about them.
func (r Region) saysEnough(because string) bool {
	left := strings.ToLower(because)
	for _, entry := range slices.Backward(r.Deployments) { // web-public comes before web then
		left = strings.Replace(left, strings.ToLower(entry.ID), "", 1)
	}
	return utf8.RuneCountInString(left) >= minBecause
}

// borders puts a text on one line, and returns where in it a line or a sentence of
// the text begins. The mark of a list or a heading is a line of its own.
func borders(text string) (line []rune, begins []int) {
	for row := range strings.Lines(text) {
		isNew, ended := true, false
		for word := range strings.FieldsSeq(row) {
			if len(line) > 0 {
				line = append(line, ' ')
			}
			first, _ := utf8.DecodeRuneInString(word)
			if isNew || ended && !unicode.IsLower(first) { // else the full stop is that of "e.g."
				begins = append(begins, len(line))
			}
			line = append(line, []rune(word)...)
			isNew = isNew && strings.Trim(word, "-+*#>") == ""
			word = strings.TrimRight(word, `"')]*_”’»`)
			ended = strings.TrimRight(word, ".!?") != word
		}
	}
	return line, begins
}
