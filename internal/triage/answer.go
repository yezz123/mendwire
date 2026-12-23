// Package triage finds out which findings matter to a project, and how urgent
// they are.
//
// An agent reads the project's code and answers whether a vulnerability affects
// it. Nothing it says is taken on trust: Mendwire looks up every proof in the
// project itself, and works out the priority with fixed rules. An answer never
// hides a finding. Only a person can do that, in the configuration.
package triage

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/yezz123/mendwire/internal/model"
)

// Verdict says whether a vulnerability affects a project.
type Verdict string

// Verdicts.
const (
	Affected    Verdict = "affected"
	NotAffected Verdict = "not affected"
	NotSure     Verdict = "not sure"
)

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
	// Asked is when the agent answered, and Model is who it was.
	Asked time.Time `json:"asked,omitzero"`
	Model string    `json:"model,omitempty"`
	// Basis identifies the versions and the advisory text the answer is about.
	Basis string `json:"basis,omitempty"`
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
)

// secret matches well-known kinds of credentials. The agent is told not to
// repeat any, and this catches the obvious ones.
var secret = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)|` +
	`\b(?:sk-ant-|sk_live_|gh[pousr]_|github_pat_|AKIA|xox[abpr]-)[A-Za-z0-9_-]{10,}|\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*`)

// Redact hides well-known kinds of credentials in a text, such as a log.
//
// The number of lines stays the same.
func Redact(text string) string {
	return secret.ReplaceAllStringFunc(text, func(found string) string {
		return Removed + strings.Repeat("\n", strings.Count(found, "\n"))
	})
}

// Removed stands in the place of a credential.
const Removed = "[removed]"

// Validate checks the form of an answer. It is also used on answers that were
// saved, because the file could have been changed.
func (a Answer) Validate() error {
	switch {
	case !slices.Contains([]Verdict{Affected, NotAffected, NotSure}, a.Verdict):
		return fmt.Errorf("the answer must be %q, %q or %q, not %q", Affected, NotAffected, NotSure, a.Verdict)
	case !slices.Contains([]Reach{"", ReachEasy, ReachHard, ReachUnknown}, a.Reach):
		return fmt.Errorf("reach must be %q, %q or %q, not %q", ReachEasy, ReachHard, ReachUnknown, a.Reach)
	case utf8.RuneCountInString(a.Reason) < minReason:
		return errors.New("the reason is missing or too short")
	case utf8.RuneCountInString(a.Reason) > maxReason:
		return fmt.Errorf("the reason is longer than %d characters", maxReason)
	case secret.MatchString(a.Reason):
		return errors.New("the reason contains something that looks like a password or key")
	case len(a.Proof) > maxProof:
		return fmt.Errorf("there are more than %d proofs", maxProof)
	case len(a.Proof) == 0 && a.Verdict != NotSure:
		return fmt.Errorf("%q needs a proof", a.Verdict)
	}
	for _, proof := range a.Proof {
		if (proof.File == "") == (proof.Search == "") {
			return errors.New("a proof is either a line of a file or a search")
		}
		if proof.File != "" && !filepath.IsLocal(proof.File) {
			return fmt.Errorf("%s is not inside the project", proof.File)
		}
		if proof.Search != "" && a.Verdict != NotAffected {
			return fmt.Errorf("a search that finds nothing cannot prove %q", a.Verdict)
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
