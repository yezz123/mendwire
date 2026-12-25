package triage

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/redact"
)

const (
	// maxCorrections is how many of them one question holds.
	maxCorrections = 5
	// maxCorrectionBytes is the size of a file with all of them.
	maxCorrectionBytes = 8 << 20
)

// Correction is what a person wrote about an answer of the agent. Whoever reads it on
// GitHub makes sure that this person may decide. It is a hint and no proof: nobody has
// looked up what it says.
type Correction struct {
	Vulnerability string `json:"vulnerability"`
	// Repository is the project that it is about, and Packages are those that have the
	// vulnerability there.
	Repository string   `json:"repository"`
	Packages   []string `json:"packages"`
	// Verdict is Affected or NotAffected.
	Verdict Verdict `json:"answer"`
	Reason  string  `json:"reason"`
	// Said is what the agent had answered, and Because its reason. Both are empty when
	// nobody knows.
	Said    Verdict `json:"said,omitempty"`
	Because string  `json:"because,omitempty"`
	// By is the account of the person, and Link leads to the text.
	By      string    `json:"by"`
	Link    string    `json:"link"`
	Written time.Time `json:"written"`
}

// Corrections is what people wrote about answers, in all projects.
type Corrections struct {
	Known []Correction `json:"corrections"`
	// Problem says why some can be missing.
	Problem string `json:"problem,omitempty"`
}

// Save writes them to a file for `mendwire run`, whose job cannot read issues.
func (c Corrections) Save(path string) error {
	data, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

// LoadCorrections reads such a file. Without it a run goes on, and says that it does not
// know them.
func LoadCorrections(path string) Corrections {
	loaded, err := loadCorrections(path)
	if err != nil {
		return Corrections{Problem: "what people corrected is not known: " + err.Error()}
	}
	return loaded
}

func loadCorrections(path string) (loaded Corrections, err error) {
	file, err := os.Open(path)
	if err != nil {
		return loaded, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxCorrectionBytes+1))
	if err != nil {
		return loaded, err
	}
	if len(data) > maxCorrectionBytes {
		return loaded, fmt.Errorf("%s is larger than %d MB", path, maxCorrectionBytes>>20)
	}
	if err := json.Unmarshal(data, &loaded); err != nil {
		return Corrections{}, fmt.Errorf("%s: %w", path, err)
	}
	return loaded, nil
}

// Corrected is a correction as an agent reads it.
type Corrected struct {
	Vulnerability string
	// ThisProject is false when the person wrote about another project.
	ThisProject    bool
	Answer, Reason string
	AgentSaid      string `json:",omitempty"`
	AgentReason    string `json:",omitempty"`
}

// Valid reports whether a correction says something. A program can have changed the
// file that it comes from.
func (c Correction) Valid() bool {
	return c.Vulnerability != "" && c.Repository != "" && c.Reason != "" && (c.Verdict == Affected || c.Verdict == NotAffected)
}

// How close a correction is to a finding, the closest first.
const (
	sameFinding  = iota // the same vulnerability in the same package of the project
	samePackage         // another vulnerability in this package of the project
	sameAdvisory        // the same vulnerability somewhere else
	unrelated
)

func (c Correction) distance(repository string, finding model.Finding) int {
	here := strings.EqualFold(c.Repository, repository) && slices.ContainsFunc(c.Packages, func(name string) bool { return model.SameName(name, finding.Component.Name) })
	same := slices.ContainsFunc(finding.Advisory.IDs(), func(id string) bool { return strings.EqualFold(id, c.Vulnerability) })
	switch {
	case here && same:
		return sameFinding
	case here:
		return samePackage
	case same:
		return sameAdvisory
	}
	return unrelated
}

// corrections returns those that can help with a finding, at most as far away as
// a limit: the closest first, and then the newest.
func (r Request) corrections(limit int, findings ...model.Finding) []Correction {
	distance := func(c Correction) int {
		closest := unrelated
		for _, finding := range findings {
			closest = min(closest, c.distance(r.Repository, finding))
		}
		return closest
	}
	found := slices.DeleteFunc(slices.Clone(r.Corrections.Known), func(c Correction) bool { return !c.Valid() || distance(c) > limit })
	slices.SortStableFunc(found, func(a, b Correction) int {
		return cmp.Or(cmp.Compare(distance(a), distance(b)), b.Written.Compare(a.Written))
	})
	return found[:min(len(found), maxCorrections)]
}

// corrected returns what an agent reads about the topics of a question.
func (r Request) corrected(topics []*topic) []Corrected {
	findings := make([]model.Finding, len(topics))
	for i, item := range topics {
		findings[i] = item.finding
	}
	var texts []Corrected
	for _, c := range r.corrections(sameAdvisory, findings...) {
		texts = append(texts, Corrected{
			Vulnerability: c.Vulnerability, ThisProject: strings.EqualFold(c.Repository, r.Repository),
			Answer: string(c.Verdict), Reason: redact.Text(c.Reason), AgentSaid: string(c.Said), AgentReason: redact.Text(c.Because),
		})
	}
	return texts
}

// allows fails when a person's word stands against an answer about exactly this finding.
// The newest one counts. It can only make Mendwire more careful: "affected" stands
// against "not affected", and never the other way around, because only the
// configuration accepts a vulnerability.
func (r Request) allows(finding model.Finding, verdict Verdict) error {
	said := r.corrections(sameFinding, finding)
	if len(said) == 0 || said[0].Verdict != Affected || verdict != NotAffected {
		return nil
	}
	return fmt.Errorf("a person who knows this project says that it is %s: %q; look for the use that they mean, and answer %q, or %q when you cannot find it",
		said[0].Verdict, redact.Text(said[0].Reason), Affected, NotSure)
}
