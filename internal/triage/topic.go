package triage

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/model"
)

// onlySummary marks the basis of an answer that had to do without the full text
// of the advisory, because it could not be loaded.
const onlySummary = "-summary"

// topic is one vulnerability in one package, wherever the project declares it.
type topic struct {
	finding  model.Finding
	versions []string
	uses     []Use
	details  string
	short    bool // whether the full text of the advisory could not be loaded
	basis    string
	answer   *Answer
	fresh    bool     // whether the answer is from this run and passed the checks
	waits    string   // why nobody asks about it today, although it has no answer
	later    bool     // whether this request leaves it for another one
	refused  string   // why the agent's last answer did not count
	rejected string   // the same, once a model has used all its tries
	by       string   // which model that was
	state    State    // how the question ended, when it ended without an answer
	problem  string   // what went wrong
	notes    []string // which models could not be used
}

// pressing reports whether the question may use the money for urgent ones.
func (t *topic) pressing() bool { return Pressing(t.finding) }

func (t *topic) key(repository string) string {
	return strings.Join([]string{repository, t.finding.Component.Ecosystem, t.finding.Component.Name, t.finding.Advisory.ID}, " ")
}

// outcome says how the question about the topic ended.
func (t *topic) outcome() Outcome {
	component := t.finding.Component
	outcome := Outcome{Vulnerability: t.finding.Advisory.ID, Ecosystem: component.Ecosystem, Package: component.Name, State: NotAsked, Problem: t.waits}
	switch {
	case t.answer != nil:
		outcome.State, outcome.Problem = Answered, ""
	case t.state != "" && t.waits == "":
		outcome.State, outcome.Problem = t.state, t.problem
	}
	return outcome
}

// text is everything the advisory says.
func (t *topic) text() string { return t.finding.Advisory.Summary + "\n" + t.details }

func (t *topic) files() []string {
	files := make([]string, len(t.uses))
	for i, use := range t.uses {
		files[i] = use.File
	}
	return files
}

// topicsOf groups the findings by package and vulnerability, most urgent first.
func topicsOf(request Request) []*topic {
	findings := slices.Clone(request.Findings)
	sortByPriority(findings, nil)
	var topics []*topic
	index := map[string]*topic{}
	for _, finding := range findings {
		component := finding.Component
		if OnlyInTools(finding) && !request.Asked {
			continue
		}
		item := &topic{finding: finding}
		if known := index[item.key("")]; known != nil {
			item = known
		} else {
			index[item.key("")] = item
			topics = append(topics, item)
		}
		if !slices.Contains(item.versions, component.Version) {
			item.versions = append(item.versions, component.Version)
			slices.Sort(item.versions)
		}
		item.uses = append(item.uses, Use{component.Version, component.Path, component.Scope})
	}
	return topics
}

// basis stands for all that an answer rests on, apart from the code. When it
// changes, the agent looks again.
func (r Request) basis(item *topic) string {
	facts := []string{strings.Join(item.versions, " "), item.text()}
	if r.Notes != "" {
		facts = append(facts, r.Notes)
	}
	for _, accepted := range r.acceptedIn(item.finding.Component) {
		facts = append(facts, accepted.Vulnerability, accepted.Reason)
	}
	for _, c := range r.corrections(samePackage, item.finding) {
		facts = append(facts, "correction", c.Vulnerability, string(c.Verdict), c.Reason)
	}
	// The text about the organization is left out on purpose: one edit of it would
	// ask, and pay for, every open question of every repository again. So is where
	// somebody saw that something is public, because a line there moves easily.
	if len(r.Regions) > 0 {
		regions, err := json.Marshal(withoutProofs(r.Regions))
		if err != nil { // plain strings always encode
			panic(err)
		}
		facts = append(facts, "regions", string(regions))
	}
	sum := sha256.Sum256(fmt.Appendf(nil, "%q", facts))
	basis := hex.EncodeToString(sum[:8])
	if item.short {
		basis += onlySummary
	}
	return basis
}
