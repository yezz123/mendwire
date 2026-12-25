package bundle

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"

	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/scanner"
	"github.com/yezz123/mendwire/internal/triage"
)

// CodeRepair is about the places in the project's own code where one rule finds a
// mistake in one file, and triage calls it real.
type CodeRepair struct {
	Rule  string `json:"rule"`
	File  string `json:"file"`
	Lines []int  `json:"lines"`
	// Patch is the file name of the change, which adds Tests. It is empty when there
	// is nothing to propose, and Skipped then says why.
	Patch   string `json:"patch,omitempty"`
	Skipped string `json:"skipped,omitempty"`
	// Tests are the new files that show the mistake. Output is what the project's
	// tests say with them and without the repair.
	Tests  []string `json:"tests,omitempty"`
	Output string   `json:"output,omitempty"`
	Agent  *Agent   `json:"agent,omitempty"`
}

// Weaknesses lists the places.
func (r CodeRepair) Weaknesses() []model.Weakness {
	_, severity, _ := scanner.CodeRule(r.Rule)
	var all []model.Weakness
	for _, line := range r.Lines {
		all = append(all, model.Weakness{Tool: scanner.Opengrep, Rule: r.Rule, File: r.File, Line: line, Severity: severity})
	}
	return all
}

// Judgements returns what triage says about the places.
func (r CodeRepair) Judgements(judged triage.Judged) []triage.Judgement {
	id := model.Weakness{Tool: scanner.Opengrep, Rule: r.Rule}.ID()
	var about []triage.Judgement
	for _, judgement := range judged.Judgements {
		if judgement.Rule == id && judgement.File == r.File && slices.Contains(r.Lines, judgement.Line) && judgement.Verdict == triage.Real {
			about = append(about, judgement)
		}
	}
	return about
}

// PatchFor returns the file name for the change in a repository.
func (r CodeRepair) PatchFor(repository string) string {
	sum := sha256.Sum256(fmt.Appendf(nil, "%q", []string{repository, "code", r.Rule, r.File}))
	return hex.EncodeToString(sum[:8]) + ".patch"
}

// maxRepairs is how many mistakes one project can have repairs for. The patches
// are far fewer, because each one costs two runs of the agent.
const maxRepairs = 10_000

func (r Repository) checkCode(dir string) error {
	if len(r.CodeRepairs) > maxRepairs {
		return errors.New("too many mistakes in the code have a repair")
	}
	var problems []error
	seen := map[[2]string]bool{}
	for _, repair := range r.CodeRepairs {
		if seen[[2]string{repair.Rule, repair.File}] {
			problems = append(problems, fmt.Errorf("the mistake %s in %q has two repairs", repair.Rule, repair.File))
		}
		seen[[2]string{repair.Rule, repair.File}] = true
		if err := repair.check(dir, r.Name, r.Judged); err != nil {
			problems = append(problems, fmt.Errorf("the repair of %q in %q: %w", repair.Rule, repair.File, err))
		}
	}
	return errors.Join(problems...)
}

func (r CodeRepair) check(dir, repository string, judged triage.Judged) error {
	if _, _, known := scanner.CodeRule(r.Rule); !known {
		return errors.New("no rule has this name")
	}
	if !validFile(r.File) {
		return errors.New("this is not the name of a file")
	}
	increasing := slices.IsSorted(r.Lines) && len(slices.Compact(slices.Clone(r.Lines))) == len(r.Lines)
	if len(r.Lines) == 0 || len(r.Lines) > maxProblems || r.Lines[0] < 1 || !increasing {
		return errors.New("the lines are wrong")
	}
	if r.Patch == "" {
		return nil
	}
	if r.Patch != r.PatchFor(repository) {
		return fmt.Errorf("unexpected patch %q", r.Patch)
	}
	if len(r.Judgements(judged)) < len(r.Lines) {
		return errors.New("nobody said that all of these are real mistakes")
	}
	if len(r.Tests) == 0 || len(r.Tests) > maxProblems {
		return errors.New("no test shows the mistake")
	}
	for _, file := range r.Tests {
		if !validFile(file) || !scanner.IsTest(file) || len(Protected([]string{file})) > 0 {
			return fmt.Errorf("%q cannot be a new test", file)
		}
	}
	return CheckPatch(dir, r.Patch)
}
