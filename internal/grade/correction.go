package grade

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/triage"
)

// maxCorrected is the length of the texts of a correction, in characters. A comment on
// GitHub has the same limit.
const maxCorrected = 500

// Correction is what a person wrote about an answer of the agent to another question.
type Correction struct {
	Vulnerability string `json:"vulnerability"`
	Package       string `json:"package"`
	// AnotherProject says that the answer was not about this repository.
	AnotherProject bool           `json:"another_project,omitempty"`
	Verdict        triage.Verdict `json:"answer"`
	Reason         string         `json:"reason"`
	// Said is what the agent had answered, and Because its reason.
	Said    triage.Verdict `json:"said,omitempty"`
	Because string         `json:"because,omitempty"`
}

// checkCorrection refuses one that tells the agent the label of a question. The arm would
// then measure whether an agent can copy.
func (f File) checkCorrection(c Correction) error {
	switch {
	case c.Vulnerability == "" || c.Package == "":
		return errors.New("the vulnerability and the package are needed")
	case c.Verdict != triage.Affected && c.Verdict != triage.NotAffected:
		return fmt.Errorf("answer must be %q or %q, not %q", triage.Affected, triage.NotAffected, c.Verdict)
	case strings.TrimSpace(c.Reason) == "":
		return errors.New("the reason is empty")
	case utf8.RuneCountInString(c.Reason) > maxCorrected || utf8.RuneCountInString(c.Because) > maxCorrected:
		return fmt.Errorf("a text is longer than %d characters", maxCorrected)
	case c.AnotherProject:
		return nil
	}
	if i := slices.IndexFunc(f.Questions, c.answers); i >= 0 {
		return fmt.Errorf("it gives away the answer of question %q: leave one of them out", f.Questions[i].ID)
	}
	return nil
}

func (c Correction) answers(q Question) bool {
	return model.SameName(c.Package, q.Package) && slices.ContainsFunc(q.Advisory.IDs(), func(id string) bool { return strings.EqualFold(id, c.Vulnerability) })
}

// KnownCorrections returns the corrections as triage takes them, for a repository.
func (f File) KnownCorrections(repository string) []triage.Correction {
	known := make([]triage.Correction, len(f.Corrections))
	for i, c := range f.Corrections {
		known[i] = triage.Correction{
			Vulnerability: c.Vulnerability, Repository: repository, Packages: []string{c.Package},
			Verdict: c.Verdict, Reason: c.Reason, Said: c.Said, Because: c.Because,
		}
		if c.AnotherProject {
			known[i].Repository = "another project"
		}
	}
	return known
}
