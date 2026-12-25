package grade

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/triage"
)

// File is the answer file of one repository: the questions, and what people
// labelled.
type File struct {
	// Commit is the commit of the repository that the questions are about.
	Commit string `json:"commit"`
	Notes  string `json:"notes,omitempty"`
	// Organization and RegionNotes are what people knew when the questions were
	// made, like Notes. Only the arms that measure them show them to an agent.
	Organization string        `json:"organization,omitempty"`
	RegionNotes  []RegionNotes `json:"region_notes,omitempty"`
	// Corrections is what people wrote about other answers. Only the arm that measures
	// them shows them to an agent.
	Corrections []Correction `json:"corrections,omitempty"`
	Questions   []Question   `json:"questions"`
}

// Question is one vulnerability in one package, with the advisory as it was
// when somebody fetched it.
type Question struct {
	ID string `json:"id"`
	// Group is needed, and ties together questions about one package. The eval
	// holds out by group, and bootstraps its intervals by group. Questions that a
	// patch made have groups of their own.
	Group     string         `json:"group"`
	Ecosystem string         `json:"ecosystem"`
	Package   string         `json:"package"`
	Versions  []string       `json:"versions"`
	Advisory  model.Advisory `json:"advisory"`
	// FixedVersion is the first version that the advisory says is fixed.
	FixedVersion string `json:"fixed_version,omitempty"`
	Details      string `json:"details,omitempty"`
	// Fetched is the day the advisory was fetched, as YYYY-MM-DD.
	Fetched string `json:"fetched"`
	Label   *Label `json:"label,omitempty"`
	// Visible says whether the vulnerable code can be seen from the project.
	Visible *bool    `json:"visible,omitempty"`
	Regions []Region `json:"regions,omitempty"`
	// Pool is "random" or "enriched".
	Pool    string `json:"pool"`
	Made    *Made  `json:"made,omitempty"`
	HeldOut bool   `json:"held_out,omitempty"`
}

// Label is what the people agreed on.
type Label struct {
	Verdict triage.Verdict `json:"answer"`
	Reach   triage.Reach   `json:"reach"`
	Reason  string         `json:"reason"`
	Proof   []triage.Proof `json:"proof,omitempty"`
	// By names the people who labelled the question.
	By      []string `json:"by"`
	Agreed  bool     `json:"agreed"`
	Version int      `json:"version"`
}

// Region is a place where the project runs, and whether the vulnerable code
// can be reached from there.
type Region struct {
	Region   string `json:"region"`
	Exposure string `json:"exposure"`
	Evidence string `json:"evidence,omitempty"`
}

// Made says that the question was made by a patch, and which question it was
// paired with.
type Made struct {
	// Patch is a file next to the answer file, or below it.
	Patch string `json:"patch"`
	// Pair is the ID of another question about the same advisory and package. That
	// can be a real one, or one that another patch made.
	Pair string `json:"pair"`
}

// The pools a question can come from.
const (
	PoolRandom   = "random"
	PoolEnriched = "enriched"
)

// The exposures of a region.
const (
	ExposureReachable    = "reachable"
	ExposureNotReachable = "not reachable"
	ExposureUnknown      = "unknown"
)

var commitPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)

// Load reads an answer file through the root, so that it has to lie inside.
// It leaves out the label checks, because people fill the labels in later.
func Load(root *os.Root, name string) (File, error) {
	data, err := root.ReadFile(filepath.FromSlash(name))
	if err != nil {
		return File{}, fmt.Errorf("read %s: %w", name, err)
	}
	var file File
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&file); err != nil {
		return File{}, fmt.Errorf("%s: %w", name, err)
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return File{}, fmt.Errorf("%s: there is more than one JSON value", name)
	}
	if err := file.Validate(false); err != nil {
		return File{}, fmt.Errorf("%s: %w", name, err)
	}
	return file, nil
}

// Validate checks the form of the file. An advisory in a package is one question,
// because the agent gives one answer for it, or one for each patch. A group is
// about one package, in one pool, and held out as a whole. The texts are held to
// the checks and limits of the configuration. With labelled set, every question must
// also have a label and a visibility.
func (f File) Validate(labelled bool) error {
	if !commitPattern.MatchString(f.Commit) {
		return fmt.Errorf("commit must be 40 hexadecimal characters in lower case, not %q", f.Commit)
	}
	var problems []error
	if err := config.CheckFrozen(f.Notes, f.Organization, f.KnownRegions()); err != nil {
		problems = append(problems, err)
	}
	for i, c := range f.Corrections {
		if err := f.checkCorrection(c); err != nil {
			problems = append(problems, fmt.Errorf("corrections[%d]: %w", i, err))
		}
	}
	ids := map[string]bool{}
	groups := map[string]Question{}
	for i, q := range f.Questions {
		if q.ID == "" {
			problems = append(problems, errors.New("a question has no id"))
			continue
		}
		if j := slices.IndexFunc(f.Questions[:i], q.asksTheSame); j >= 0 {
			problems = append(problems, fmt.Errorf("questions %q and %q are both about %s in %s/%s, and get one answer: keep one of them",
				f.Questions[j].ID, q.ID, q.Advisory.ID, q.Ecosystem, q.Package))
		}
		if ids[q.ID] {
			problems = append(problems, fmt.Errorf("the id %q is used twice", q.ID))
		}
		ids[q.ID] = true
		if err := q.validate(labelled); err != nil {
			problems = append(problems, fmt.Errorf("question %q: %w", q.ID, err))
		}
		if err := f.checkPair(q); err != nil {
			problems = append(problems, fmt.Errorf("question %q: %w", q.ID, err))
		}
		if err := f.checkRegionLabels(q); err != nil {
			problems = append(problems, fmt.Errorf("question %q: %w", q.ID, err))
		}
		if q.Group == "" {
			continue // validate has reported it
		}
		first, known := groups[q.Group]
		if !known {
			groups[q.Group] = q
			continue
		}
		if first.Ecosystem != q.Ecosystem || first.Package != q.Package {
			problems = append(problems, fmt.Errorf("group %q: question %q is about %s/%s, and %q about %s/%s: a group is about one package",
				q.Group, q.ID, q.Ecosystem, q.Package, first.ID, first.Ecosystem, first.Package))
		}
		if (first.Made == nil) != (q.Made == nil) {
			problems = append(problems, fmt.Errorf("group %q mixes made and real questions, such as %q and %q: made questions need groups of their own",
				q.Group, first.ID, q.ID))
		}
		if first.HeldOut != q.HeldOut {
			problems = append(problems, fmt.Errorf("group %q is only partly held out, such as %q and %q: hold out whole groups",
				q.Group, first.ID, q.ID))
		}
		if first.Pool != q.Pool {
			problems = append(problems, fmt.Errorf("group %q is in two pools, such as %q and %q: a group has one pool",
				q.Group, first.ID, q.ID))
		}
	}
	return errors.Join(problems...)
}

// asksTheSame reports whether the agent cannot tell two questions apart: they
// are about one advisory and package, in the same code.
func (q Question) asksTheSame(other Question) bool {
	return q.Ecosystem == other.Ecosystem && model.SameName(q.Package, other.Package) && q.Advisory.ID == other.Advisory.ID &&
		q.patch() == other.patch()
}

// patch returns the patch that made the question, or "" for a real one.
func (q Question) patch() string {
	if q.Made == nil {
		return ""
	}
	return q.Made.Patch
}

// checkPair checks that a made question names another question about the same
// advisory and package.
func (f File) checkPair(q Question) error {
	if q.Made == nil || q.Made.Pair == "" {
		return nil // validate reports a pair that is empty
	}
	if q.Made.Pair == q.ID {
		return errors.New("made.pair names the question itself")
	}
	i := slices.IndexFunc(f.Questions, func(other Question) bool { return other.ID == q.Made.Pair })
	if i < 0 {
		return fmt.Errorf("made.pair %q is not a question in this file", q.Made.Pair)
	}
	if pair := f.Questions[i]; pair.Ecosystem != q.Ecosystem || !model.SameName(pair.Package, q.Package) || pair.Advisory.ID != q.Advisory.ID {
		return fmt.Errorf("made.pair %q is about %s in %s/%s, and this question about %s in %s/%s: a pair is about one advisory and package",
			pair.ID, pair.Advisory.ID, pair.Ecosystem, pair.Package, q.Advisory.ID, q.Ecosystem, q.Package)
	}
	return nil
}

func (q Question) validate(labelled bool) error {
	switch {
	case q.Group == "":
		return errors.New("group is empty: every question needs a group")
	case q.Ecosystem == "" || q.Package == "":
		return errors.New("the ecosystem and the package are needed")
	case len(q.Versions) == 0:
		return errors.New("versions is empty")
	case q.Advisory.ID == "":
		return errors.New("the advisory has no id")
	case !slices.Contains([]string{PoolRandom, PoolEnriched}, q.Pool):
		return fmt.Errorf("pool must be %q or %q, not %q", PoolRandom, PoolEnriched, q.Pool)
	}
	if _, err := time.Parse(time.DateOnly, q.Fetched); err != nil {
		return fmt.Errorf("fetched must be a day such as 2026-12-24, not %q", q.Fetched)
	}
	for _, region := range q.Regions {
		if region.Region == "" {
			return errors.New("a region has no name")
		}
		if !slices.Contains([]string{ExposureReachable, ExposureNotReachable, ExposureUnknown}, region.Exposure) {
			return fmt.Errorf("region %q: exposure must be %q, %q or %q, not %q",
				region.Region, ExposureReachable, ExposureNotReachable, ExposureUnknown, region.Exposure)
		}
	}
	if q.Made != nil {
		switch {
		case !cleanLocal(q.Made.Patch):
			return fmt.Errorf("made.patch %q is not a path inside the folder", q.Made.Patch)
		case q.Made.Pair == "":
			return errors.New("made.pair is empty")
		}
	}
	if q.Label != nil {
		if err := q.checkLabel(); err != nil {
			return fmt.Errorf("label: %w", err)
		}
	}
	if labelled {
		switch {
		case q.Label == nil:
			return errors.New("it has no label")
		case q.Visible == nil:
			return errors.New("it does not say whether the code is visible")
		}
	}
	return nil
}

// checkLabel asks the agent's own check, so that a label is held to what an
// answer is held to.
func (q Question) checkLabel() error {
	l := q.Label
	if len(l.By) == 0 {
		return errors.New("by names nobody")
	}
	for _, proof := range l.Proof {
		if proof.File != "" && !cleanLocal(proof.File) { // the agent's proof could never match it
			return fmt.Errorf("the proof names %q, which is not a plain path inside the project", proof.File)
		}
	}
	return triage.Answer{
		Vulnerability: q.Advisory.ID, Ecosystem: q.Ecosystem, Package: q.Package, Versions: q.Versions,
		Verdict: l.Verdict, Reach: l.Reach, Reason: l.Reason, Proof: l.Proof,
	}.Validate()
}

// Eligible reports whether the question is one for the agent to answer: its
// label says affected or not sure.
func (q Question) Eligible() bool {
	return q.Label != nil && (q.Label.Verdict == triage.Affected || q.Label.Verdict == triage.NotSure)
}

// cleanLocal reports whether a path is written the plain way and lies inside
// the folder: no "./", no "..", no doubled slash and no backslash. It is written
// with slashes on every system.
func cleanLocal(p string) bool {
	return filepath.IsLocal(p) && p == path.Clean(p) && !strings.Contains(p, `\`)
}
