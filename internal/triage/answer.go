package triage

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/redact"
)

// Verdict says whether a vulnerability affects a project.
type Verdict string

// Verdicts.
const (
	Affected    Verdict = "affected"
	NotAffected Verdict = "not affected"
	NotSure     Verdict = "not sure"
)

var verdicts = []Verdict{Affected, NotAffected, NotSure}

// Reach says how hard it is for an attacker to get to the vulnerable code.
type Reach string

// Reaches.
const (
	ReachEasy    Reach = "easy"
	ReachHard    Reach = "hard"
	ReachUnknown Reach = "unknown"
)

// Answer is what the agent found out about one vulnerability in one package.
type Answer struct {
	Vulnerability string   `json:"vulnerability"`
	Ecosystem     string   `json:"ecosystem"`
	Package       string   `json:"package"`
	Versions      []string `json:"versions"`
	Verdict       Verdict  `json:"answer"`
	Reach         Reach    `json:"reach,omitempty"`
	Reason        string   `json:"reason"`
	Proof         []Proof  `json:"proof,omitempty"`
	// Exposure says for each region whether an attacker can reach the code.
	Exposure Exposures `json:"exposure,omitempty"`
	// Asked is when the agent answered, and Model is who it was.
	Asked time.Time `json:"asked,omitzero"`
	Model string    `json:"model,omitempty"`
	// Basis identifies the versions and the advisory text the answer is about.
	Basis string `json:"basis,omitempty"`
	// Unfinished marks an entry in the memory that is no answer: the agent did
	// not finish, so the question rests for a while.
	Unfinished bool `json:"unfinished,omitempty"`
	// Second is what a second agent says about the answer. It is nil when nobody
	// was asked, as in answers from before there was a second look.
	Second *Second `json:"second_look,omitempty"`
}

// Proof is something in the project that Mendwire can look up: a line of a
// file, or a text that appears nowhere in the code.
type Proof struct {
	File string `json:"file,omitempty"`
	Line int    `json:"line,omitempty"`
	// Text is copied from the line.
	Text string `json:"text,omitempty"`
	// Search is a text that the project's code does not contain.
	Search string `json:"search,omitempty"`
}

// String describes the proof for people. It leaves out the text of the line,
// which could hold something private.
func (p Proof) String() string {
	if p.Search != "" {
		return fmt.Sprintf("a search for %q finds nothing", p.Search)
	}
	return fmt.Sprintf("%s:%d", p.File, p.Line)
}

const (
	minReason = 20
	maxReason = 700
	maxProof  = 8
	maxModel  = 200 // characters of the name
)

// Validate checks the form of an answer. It is also used on answers that were
// saved, because the file could have been changed.
func (a Answer) Validate() error {
	switch {
	case !slices.Contains(verdicts, a.Verdict):
		return fmt.Errorf("the answer must be %q, %q or %q, not %q", Affected, NotAffected, NotSure, a.Verdict)
	case !slices.Contains([]Reach{"", ReachEasy, ReachHard, ReachUnknown}, a.Reach):
		return fmt.Errorf("reach must be %q, %q or %q, not %q", ReachEasy, ReachHard, ReachUnknown, a.Reach)
	case utf8.RuneCountInString(a.Model) > maxModel:
		return fmt.Errorf("the name of the model is longer than %d characters", maxModel)
	}
	if err := validReason(a.Reason); err != nil {
		return err
	}
	if err := validProof(a.Proof, a.Verdict); err != nil {
		return err
	}
	return a.Second.validate(verdicts...)
}

// validReason checks a text that people will read.
func validReason(reason string) error {
	switch {
	case utf8.RuneCountInString(reason) < minReason:
		return errors.New("the reason is missing or too short")
	case utf8.RuneCountInString(reason) > maxReason:
		return fmt.Errorf("the reason is longer than %d characters", maxReason)
	case redact.Text(reason) != reason:
		return errors.New("the reason contains something that looks like a password or key")
	}
	return nil
}

// validProof checks the form of the proofs for a verdict.
func validProof(proofs []Proof, verdict Verdict) error {
	switch {
	case len(proofs) > maxProof:
		return fmt.Errorf("there are more than %d proofs", maxProof)
	case len(proofs) == 0 && verdict != NotSure:
		return fmt.Errorf("%q needs a proof", verdict)
	}
	for _, proof := range proofs {
		if (proof.File == "") == (proof.Search == "") {
			return errors.New("a proof is either a line of a file or a search")
		}
		if proof.File != "" && !filepath.IsLocal(proof.File) {
			return fmt.Errorf("%s is not inside the project", proof.File)
		}
		if proof.Search != "" && verdict == Affected {
			return fmt.Errorf("a search that finds nothing cannot prove %q", verdict)
		}
	}
	return nil
}

// Matches reports whether the answer is about a finding.
func (a Answer) Matches(finding model.Finding) bool {
	return a.Vulnerability == finding.Advisory.ID && a.Package == finding.Component.Name && a.Ecosystem == finding.Component.Ecosystem
}

// tidy puts a text from the agent on one line.
func tidy(text string) string { return strings.Join(strings.Fields(text), " ") }
