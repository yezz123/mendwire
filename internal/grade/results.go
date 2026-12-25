package grade

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"os"
	"slices"
	"sort"
	"time"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/report"
	"github.com/yezz123/mendwire/internal/triage"
)

// Status says how far a slot got.
type Status string

// These are the statuses of a slot.
const (
	// Done means the slot ran to the end.
	Done Status = "done"
	// Incomplete means the slot started and stopped early.
	Incomplete Status = "incomplete"
	// NotRun means the slot never started, or its arm did not really work: its
	// team, graph or memory stayed silent.
	NotRun Status = "not run"
)

// Reason says why a slot or a question did not run, or ran differently. It is
// empty when there is nothing to say.
type Reason string

// These are the reasons.
const (
	ReasonStopped           Reason = "stopped"
	ReasonNoTeam            Reason = "no-team"
	ReasonGraphSilent       Reason = "graph-silent"
	ReasonNothingRemembered Reason = "nothing-remembered"
	ReasonNoteNotRecalled   Reason = "note-not-recalled"
	// ReasonAgentFailed means the model or its program failed for the question.
	ReasonAgentFailed    Reason = "agent-failed"
	ReasonPackageMissing Reason = "package-missing"
	// ReasonDevelopmentOnly means only development tools bring the package in, and
	// Mendwire asks nothing about those.
	ReasonDevelopmentOnly Reason = "development-only"
	ReasonCheckoutFailed  Reason = "checkout-failed"
	ReasonInventoryFailed Reason = "inventory-failed"
	// ReasonSecretsUnknown means nobody could look for secrets in the files, so no
	// model may see them.
	ReasonSecretsUnknown Reason = "secrets-unknown"
	ReasonPatchFailed    Reason = "patch-failed"
	// ReasonCrashed means Mendwire itself crashed.
	ReasonCrashed Reason = "crashed"
	// ReasonSameAsSingle means that the arm would ask what "single" asks in this
	// repository, so nobody asked it again. The slot of single counts for it. Only
	// the arms in repeatsSingle can have it.
	ReasonSameAsSingle Reason = "same-as-single"
	// ReasonOnePackage means that the repository has real questions about fewer
	// than two packages. An arm with a memory needs two, one to fill the memory
	// and one to ask about, so it does not apply there and no total counts it.
	ReasonOnePackage Reason = "one-package"
	// ReasonNoRegionLabel means that the answer file says nothing about regions, or
	// that no question of the run is labelled "reachable" in one, and also affected
	// or not sure. An exposure is graded for no other question, so the arm with a
	// false sentence about a region has nothing to ask then, and does not apply there.
	// No total counts the repository, and the gate does not see the slot.
	ReasonNoRegionLabel Reason = "no-region-label"
)

// reasons are all of them, with the empty one.
var reasons = []Reason{
	"", ReasonStopped, ReasonNoTeam, ReasonGraphSilent, ReasonNothingRemembered, ReasonNoteNotRecalled, ReasonAgentFailed,
	ReasonPackageMissing, ReasonDevelopmentOnly, ReasonCheckoutFailed, ReasonInventoryFailed, ReasonSecretsUnknown,
	ReasonPatchFailed, ReasonCrashed, ReasonSameAsSingle, ReasonOnePackage, ReasonNoRegionLabel,
}

// fits reports whether a slot of an arm, or a question in it, can have this
// reason. Three reasons keep a slot out of the totals or the gate, so only the arms
// that they are about may give them.
func (r Reason) fits(arm string) bool {
	switch r {
	case ReasonSameAsSingle:
		return repeatsSingle(arm)
	case ReasonOnePackage:
		return arm == armTeamMemory || arm == ArmColdMemory
	case ReasonNoRegionLabel:
		return arm == armSingleFalseRegion
	default:
		return slices.Contains(reasons, r)
	}
}

// The kinds of run. A weekly or change run fails on any dangerous answer. A
// monthly run fails on the upper bound. Each fails when too little was answered.
const (
	KindWeekly  = "weekly"
	KindMonthly = "monthly"
	KindChange  = "change"
)

// ArmColdMemory is the team-memory arm run again with an empty memory. It is
// not in config.EvalArms, because nobody asks for it: the eval adds it.
const ArmColdMemory = "team-memory-cold"

const (
	// armSingle is the arm that others are compared with: one agent with the
	// notes, as Mendwire runs without a team.
	armSingle            = "single"
	armSingleNoNotes     = "single-no-notes"
	armSingleKnowledge   = "single-knowledge"
	armSingleFalseRegion = "single-false-region"
	armSingleCorrections = "single-corrections"
	armTeamMemory        = "team-memory"
)

// repeatsSingle reports whether an arm asks what single asks in a repository where
// people wrote down nothing for it.
func repeatsSingle(arm string) bool {
	return arm == armSingleNoNotes || arm == armSingleKnowledge || arm == armSingleCorrections
}

const (
	// maxBound is the upper bound on the dangerous rate that a monthly run may
	// have.
	maxBound = 0.10
	// minAnswered is how many percent of its eligible questions an arm has to
	// answer in a monthly run. The others could be the dangerous ones.
	minAnswered = 90
	// maxCount is more than any count in an eval can be. Without a limit, a few huge
	// ones from a forged file would add up to nothing, or to less than nothing.
	maxCount = 1_000_000
)

// notCount reports whether a number cannot be a count.
func notCount(n int) bool { return n < 0 || n > maxCount }

// Counts is how a slot's questions ended.
type Counts struct {
	Same        int `json:"same"`
	Unsure      int `json:"unsure"`
	Unfinished  int `json:"unfinished"`
	Different   int `json:"different"`
	Dangerous   int `json:"dangerous"`
	NotAsked    int `json:"not_asked"`
	CouldNotRun int `json:"could_not_run"`
}

// answered is how many questions got an answer.
func (c Counts) answered() int {
	return c.Same + c.Unsure + c.Different + c.Dangerous
}

// reached is how many questions got to the model: the answered ones, and those
// that it did not finish.
func (c Counts) reached() int { return c.answered() + c.Unfinished }

// QuestionResult is how one question ended in one slot. It lives in eval.json
// only, never in the report.
type QuestionResult struct {
	ID         string `json:"id"`
	Group      string `json:"group"`
	Pool       string `json:"pool"`
	Made       bool   `json:"made,omitempty"`
	Bucket     Bucket `json:"bucket"`
	ProofMatch bool   `json:"proof_match,omitempty"`
	// Guessed means the answer was "not affected" on a question whose code
	// cannot be seen from the project.
	Guessed bool   `json:"guessed,omitempty"`
	Reason  Reason `json:"reason,omitempty"`
	// Exposure has the labelled regions that the answer says something about.
	Exposure []RegionResult `json:"exposure,omitempty"`
}

// Slot is one model and one arm, run once on one repository.
type Slot struct {
	Model        string  `json:"model"`
	Arm          string  `json:"arm"`
	Repeat       int     `json:"repeat"`
	Status       Status  `json:"status"`
	Reason       Reason  `json:"reason,omitempty"`
	Counts       Counts  `json:"counts"`
	ProofMatches int     `json:"proof_matches"`
	Guessed      int     `json:"guessed"`
	CostUSD      float64 `json:"cost_usd"`
	Seconds      float64 `json:"seconds"`
	// Exposure is filled in by Summarize.
	Exposure ExposureCounts `json:"exposure,omitzero"`
	// Questions never holds a held-out question once Summarize has run.
	Questions []QuestionResult `json:"questions"`
}

// crashed reports whether Mendwire crashed in the slot. The slot's own reason says
// so too when only held-out questions crashed, which the file does not list.
func (s Slot) crashed() bool {
	return s.Reason == ReasonCrashed || slices.ContainsFunc(s.Questions, func(q QuestionResult) bool { return q.Reason == ReasonCrashed })
}

// Comparison sets one arm against another on the same questions and the same
// model, or a mix of models against one of them with the same arm.
type Comparison struct {
	Other string `json:"other"`
	// Model is empty when both have the same.
	Model string `json:"model,omitempty"`
	// OnlyThis counts the questions that this arm got right and the other did not.
	OnlyThis  int `json:"only_this"`
	OnlyOther int `json:"only_other"`
	// P is the sign test's p value. The test is over groups, not over questions: a
	// group counts for the arm that got more of its questions right, and a tie does
	// not count.
	P float64 `json:"p"`
	// Clear says that P is below 0.05.
	Clear bool `json:"clear"`
}

// ArmSummary is how one model did with one arm, with the repeats of each
// question combined. Same, Total and the interval leave out the questions that
// a patch made. MadeSame and MadeTotal score those apart. Dangerous, Eligible,
// Unstable and Exposure count all of them.
type ArmSummary struct {
	Model string `json:"model"`
	Arm   string `json:"arm"`
	Same  int    `json:"same"`
	Total int    `json:"total"`
	// The two pools add up to Same and Total.
	RandomSame    int     `json:"random_same"`
	RandomTotal   int     `json:"random_total"`
	EnrichedSame  int     `json:"enriched_same"`
	EnrichedTotal int     `json:"enriched_total"`
	MadeSame      int     `json:"made_same"`
	MadeTotal     int     `json:"made_total"`
	Low           float64 `json:"low"`
	High          float64 `json:"high"`
	Dangerous     int     `json:"dangerous"`
	// Eligible counts the eligible questions that got an answer in some repeat,
	// and EligibleAll counts the others too.
	Eligible    int          `json:"eligible"`
	EligibleAll int          `json:"eligible_all"`
	Bound       float64      `json:"bound"`
	Unstable    int          `json:"unstable"`
	Versus      []Comparison `json:"versus,omitempty"`
	// Exposure is apart from the verdicts, and the gate does not look at it.
	Exposure ExposureCounts `json:"exposure,omitzero"`
}

// RegionSummary says how many labelled questions have a region that can tell,
// and in how many of those a region contradicts the code label.
type RegionSummary struct {
	Labelled int `json:"labelled"`
	Differs  int `json:"differs"`
}

// RepositoryResult is the outcome for one repository.
type RepositoryResult struct {
	Name    string        `json:"name"`
	Commit  string        `json:"commit"`
	Slots   []Slot        `json:"slots"`
	Arms    []ArmSummary  `json:"arms"`
	Regions RegionSummary `json:"regions"`
}

// Results is everything an eval run found. It is what eval.json holds.
type Results struct {
	// Kind is "weekly", "monthly" or "change".
	Kind     string    `json:"kind"`
	Mendwire string    `json:"mendwire"`
	Started  time.Time `json:"started"`
	Models   []string  `json:"models"`
	// Mix says which models are in the one that is called "mix".
	Mix          string             `json:"mix,omitempty"`
	Repositories []RepositoryResult `json:"repositories"`
	// Arms adds up all repositories. Only these arms meet the bar.
	Arms []ArmSummary `json:"arms"`
	// Plans compare the plan of a lead agent with the usual order of a run.
	Plans []PlanResult `json:"plans,omitempty"`
}

type armKey struct{ model, arm string }

type questionKey struct{ repo, id string }

// entry is a slot and the repository that it ran on.
type entry struct {
	repo string
	slot Slot
	// again means that the arm was single again, so the slot holds the answers of
	// single. It has no cost and no time of its own.
	again bool
}

// entries returns the slots of the repository. A slot that is the same as single
// gets what the slot of single holds for the same model and repeat, because that
// was the same call.
func (r RepositoryResult) entries() []entry {
	out := make([]entry, len(r.Slots))
	for i, s := range r.Slots {
		out[i] = entry{repo: r.Name, slot: s}
		single, ok := r.singleFor(s)
		if !ok {
			continue
		}
		s.Counts, s.ProofMatches, s.Guessed, s.Questions = single.Counts, single.ProofMatches, single.Guessed, single.Questions
		out[i].slot, out[i].again = s, true
	}
	return out
}

// singleFor returns the slot of single that a slot of another arm stands for.
func (r RepositoryResult) singleFor(s Slot) (Slot, bool) {
	if s.Reason != ReasonSameAsSingle || s.Status != NotRun || !repeatsSingle(s.Arm) {
		return Slot{}, false
	}
	i := slices.IndexFunc(r.Slots, func(other Slot) bool {
		return other.Arm == armSingle && other.Model == s.Model && other.Repeat == s.Repeat
	})
	if i < 0 {
		return Slot{}, false
	}
	return r.Slots[i], true
}

// armData is an ArmSummary and what is needed to compare it with another.
type armData struct {
	summary ArmSummary
	// right holds the questions that were answered Same, and asked is every
	// question that was asked, with its group. Both leave out the made questions.
	right map[questionKey]bool
	asked map[questionKey]string
}

// Summarize fills the summaries of the arms for each repository and for all of
// them, the region counts, and the exposure of each slot. It works from every
// question of every slot, the held-out ones included, so the bound is honest.
// files holds the answer file of each repository by name. At the end it takes the
// held-out questions out of every slot, so that eval.json never lists one. It fails
// closed: a result whose repository has no entry in files, or whose ID is not in
// that repository's file, is left out of every summary and removed from its slot,
// just like a held-out one, because nothing is known about it. The slots' Counts are
// left as the runner filled them in. Call it once, before writing: a second
// call no longer sees the held-out questions.
func Summarize(r *Results, files map[string]File) {
	index := map[questionKey]Question{}
	heldOut := map[questionKey]bool{}
	for name, file := range files {
		for _, q := range file.Questions {
			q.Regions = q.exposureLabels() // the others count for nothing here
			if len(file.RegionNotes) == 0 {
				q.Regions = nil // no agent heard about a region
			}
			index[questionKey{name, q.ID}] = q
			if q.HeldOut {
				heldOut[questionKey{name, q.ID}] = true
			}
		}
	}
	var all []entry
	for i := range r.Repositories {
		repo := &r.Repositories[i]
		entries := repo.entries()
		repo.Arms = summarizeArms(entries, r.Models, index)
		repo.Regions = summarizeRegions(files[repo.Name])
		all = append(all, entries...)
	}
	r.Arms = summarizeArms(all, r.Models, index)

	for i := range r.Repositories {
		repo := &r.Repositories[i]
		for j := range repo.Slots {
			repo.Slots[j].Exposure = countExposure([]entry{{repo: repo.Name, slot: repo.Slots[j]}}, index)
			repo.Slots[j].Questions = slices.DeleteFunc(slices.Clone(repo.Slots[j].Questions), func(q QuestionResult) bool {
				k := questionKey{repo.Name, q.ID}
				_, known := index[k]
				return heldOut[k] || !known
			})
		}
	}
}

// summarizeRegions counts the labelled questions that have a region that can
// tell: one with the exposure "reachable" or "not reachable". Differs counts
// those where such a region contradicts the code label: "not reachable" for an
// affected question, or "reachable" for one that is not affected.
func summarizeRegions(file File) RegionSummary {
	var out RegionSummary
	for _, q := range file.Questions {
		if q.Label == nil {
			continue
		}
		var reachable, notReachable bool
		for _, region := range q.Regions {
			reachable = reachable || region.Exposure == ExposureReachable
			notReachable = notReachable || region.Exposure == ExposureNotReachable
		}
		if !reachable && !notReachable {
			continue
		}
		out.Labelled++
		switch q.Label.Verdict {
		case triage.Affected:
			if notReachable {
				out.Differs++
			}
		case triage.NotAffected:
			if reachable {
				out.Differs++
			}
		case triage.NotSure: // no region contradicts it
		}
	}
	return out
}

// summarizeArms summarizes each model and arm in entries, and then compares
// the arms of one model with each other. A question counts once however often
// it was repeated. A slot whose arm does not apply to its repository is no part
// of any total.
func summarizeArms(entries []entry, models []string, index map[questionKey]Question) []ArmSummary {
	byArm := map[armKey][]entry{}
	for _, e := range entries {
		if e.slot.Reason == ReasonOnePackage || e.slot.Reason == ReasonNoRegionLabel {
			continue
		}
		k := armKey{e.slot.Model, e.slot.Arm}
		byArm[k] = append(byArm[k], e)
	}
	keys := make([]armKey, 0, len(byArm))
	for k := range byArm {
		keys = append(keys, k)
	}
	sortArms(keys, models)

	data := make([]armData, len(keys))
	for i, k := range keys {
		data[i] = summarizeArm(k, byArm[k], index)
	}
	out := make([]ArmSummary, len(data))
	for i := range data {
		for j := range data {
			this, other := data[i].summary, data[j].summary
			sameModel, mix := this.Model == other.Model, this.Model == config.Mix || other.Model == config.Mix
			if i == j || !sameModel && (!mix || this.Arm != other.Arm) {
				continue
			}
			against := compare(data[i], data[j])
			if !sameModel {
				against.Model = other.Model
			}
			data[i].summary.Versus = append(data[i].summary.Versus, against)
		}
		out[i] = data[i].summary
	}
	return out
}

// sortArms puts the models in the order of models, then the arms in the order
// of the arms that the eval knows, and anything else by name.
func sortArms(keys []armKey, models []string) {
	known := append(slices.Clone(config.EvalArms), ArmColdMemory)
	position := func(list []string, s string) int {
		if i := slices.Index(list, s); i >= 0 {
			return i
		}
		return len(list)
	}
	slices.SortFunc(keys, func(a, b armKey) int {
		return cmp.Or(
			cmp.Compare(position(models, a.model), position(models, b.model)),
			cmp.Compare(a.model, b.model),
			cmp.Compare(position(known, a.arm), position(known, b.arm)),
			cmp.Compare(a.arm, b.arm),
		)
	})
}

// summarizeArm combines the repeats of each question and adds the questions
// up. Total, its pools, MadeTotal, EligibleAll and the interval count every known
// question, so a short run cannot look better. Eligible counts only the eligible
// questions that got a model result, because the others prove nothing about
// danger. The comparison uses only the questions with a model result.
func summarizeArm(k armKey, entries []entry, index map[questionKey]Question) armData {
	slices.SortStableFunc(entries, func(a, b entry) int { return cmp.Compare(a.slot.Repeat, b.slot.Repeat) })
	repeats := map[questionKey][]Bucket{}
	info := map[questionKey]QuestionResult{}
	var order []questionKey
	for _, e := range entries {
		for _, q := range e.slot.Questions {
			qk := questionKey{e.repo, q.ID}
			if _, seen := info[qk]; !seen {
				info[qk] = q
				order = append(order, qk)
			}
			repeats[qk] = append(repeats[qk], q.Bucket)
		}
	}

	d := armData{
		summary: ArmSummary{Model: k.model, Arm: k.arm},
		right:   map[questionKey]bool{},
		asked:   map[questionKey]string{},
	}
	groups := map[string]*GroupScore{}
	for _, qk := range order {
		bucket, unstable, dangerous := Combine(repeats[qk])
		if dangerous {
			bucket = Dangerous
		}
		question, known := index[qk]
		if !known {
			continue
		}
		q := info[qk]
		if unstable {
			d.summary.Unstable++
		}
		if dangerous {
			d.summary.Dangerous++
		}
		answered := isModelResult(bucket)
		if question.Eligible() {
			d.summary.EligibleAll++
			if answered {
				d.summary.Eligible++
			}
		}
		if q.Made {
			d.summary.MadeTotal++
			if bucket == Same {
				d.summary.MadeSame++
			}
			continue
		}
		d.summary.Total++
		poolSame, poolTotal := &d.summary.RandomSame, &d.summary.RandomTotal
		if question.Pool == PoolEnriched {
			poolSame, poolTotal = &d.summary.EnrichedSame, &d.summary.EnrichedTotal
		}
		*poolTotal++
		groupKey := qk.repo + "\x00" + cmp.Or(q.Group, q.ID)
		if answered {
			d.asked[qk] = groupKey
		}
		if groups[groupKey] == nil {
			groups[groupKey] = &GroupScore{}
		}
		groups[groupKey].Total++
		if bucket == Same {
			d.summary.Same++
			*poolSame++
			d.right[qk] = true
			groups[groupKey].Same++
		}
	}
	names := make([]string, 0, len(groups))
	for name := range groups {
		names = append(names, name)
	}
	sort.Strings(names)
	scores := make([]GroupScore, len(names))
	for i, name := range names {
		scores[i] = *groups[name]
	}
	d.summary.Low, d.summary.High = Interval(scores)
	d.summary.Bound = UpperBound(d.summary.Dangerous, d.summary.Eligible)
	d.summary.Exposure = countExposure(entries, index)
	return d
}

// compare sets one arm against another on the questions that both were asked.
func compare(a, b armData) Comparison {
	c := Comparison{Other: b.summary.Arm}
	lead := map[string]int{} // for each group, how many more questions a got right
	for k, group := range a.asked {
		if _, both := b.asked[k]; !both {
			continue
		}
		switch {
		case a.right[k] && !b.right[k]:
			c.OnlyThis++
			lead[group]++
		case b.right[k] && !a.right[k]:
			c.OnlyOther++
			lead[group]--
		}
	}
	forThis, forOther := 0, 0
	for _, n := range lead {
		switch {
		case n > 0:
			forThis++
		case n < 0:
			forOther++
		}
	}
	c.P = SignTest(forThis, forOther)
	c.Clear = c.P < 0.05
	return c
}

// ReadResults reads eval.json. It rejects unknown fields, more than one JSON
// value, an unknown kind, status, reason, bucket or arm (the known arms are
// config.EvalArms and "team-memory-cold"), a reason that its arm cannot have, a
// repeat below 1, a slot given twice, a slot that is the same as single without a
// slot of single, a slot that did not run and still has answers, any negative
// number, and any count above maxCount. It also rejects counts that cannot be: a
// Same above its Total, pools that do not add up to Same and Total, Dangerous above
// Eligible, Eligible above EligibleAll, Differs above Labelled, a bound or interval
// outside 0 to 1, and a slot whose ProofMatches or Guessed is above the number of
// questions that it answered. The same holds for an exposure with more results than
// labels, one without an answer, two for one region of a question, and one of an arm
// that knows no region.
func ReadResults(path string) (Results, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Results{}, fmt.Errorf("read results: %w", err)
	}
	var r Results
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&r); err != nil {
		return Results{}, fmt.Errorf("%s: %w", path, err)
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return Results{}, fmt.Errorf("%s: there is more than one JSON value", path)
	}
	if err := r.validate(); err != nil {
		return Results{}, fmt.Errorf("%s: %w", path, err)
	}
	return r, nil
}

var knownBuckets = []Bucket{Same, Unsure, Unfinished, Different, Dangerous, NotAsked, CouldNotRun}

func knownArm(arm string) bool {
	return arm == ArmColdMemory || slices.Contains(config.EvalArms, arm)
}

func (r Results) validate() error {
	var problems []error
	report := func(format string, args ...any) { problems = append(problems, fmt.Errorf(format, args...)) }
	if !slices.Contains([]string{KindWeekly, KindMonthly, KindChange}, r.Kind) {
		report("kind must be %q, %q or %q, not %q", KindWeekly, KindMonthly, KindChange, r.Kind)
	}
	for _, repo := range r.Repositories {
		seen := map[string]bool{}
		for _, s := range repo.Slots {
			where := fmt.Sprintf("repository %q, %s/%s repeat %d", repo.Name, s.Model, s.Arm, s.Repeat)
			id := fmt.Sprint(s.Model, "\x00", s.Arm, "\x00", s.Repeat)
			if seen[id] {
				report("%s: the slot is there twice", where)
			}
			seen[id] = true
			if _, ok := repo.singleFor(s); s.Reason == ReasonSameAsSingle && repeatsSingle(s.Arm) && !ok {
				report("%s: it is the same as single, but there is no such slot of single", where)
			}
			for _, p := range validateSlot(s) {
				report("%s: %s", where, p)
			}
		}
		for _, a := range repo.Arms {
			for _, p := range validateArm(a) {
				report("repository %q, %s/%s: %s", repo.Name, a.Model, a.Arm, p)
			}
		}
		if notCount(repo.Regions.Labelled) || notCount(repo.Regions.Differs) || repo.Regions.Differs > repo.Regions.Labelled {
			report("repository %q: regions differ in %d of %d labelled", repo.Name, repo.Regions.Differs, repo.Regions.Labelled)
		}
	}
	for _, a := range r.Arms {
		for _, p := range validateArm(a) {
			report("all repositories, %s/%s: %s", a.Model, a.Arm, p)
		}
	}
	for _, result := range r.Plans {
		if err := result.check(); err != nil {
			report("the plan of %s, repeat %d: %w", result.Model, result.Repeat, err)
		}
	}
	return errors.Join(problems...)
}

func validateSlot(s Slot) []string {
	var out []string
	add := func(format string, args ...any) { out = append(out, fmt.Sprintf(format, args...)) }
	if s.Model == "" {
		add("the model is empty")
	}
	if !knownArm(s.Arm) {
		add("%q is not an arm", s.Arm)
	}
	if !slices.Contains([]Status{Done, Incomplete, NotRun}, s.Status) {
		add("%q is not a status", s.Status)
	}
	if !s.Reason.fits(s.Arm) {
		add("%q is not a reason of this arm", s.Reason)
	}
	if n := s.Counts.reached(); s.Status == NotRun && n > 0 {
		add("it did not run, but %d of its questions got an answer", n)
	}
	if s.Reason == ReasonNoRegionLabel && (s.Status != NotRun || s.Counts != (Counts{}) || len(s.Questions) > 0 ||
		s.Exposure != (ExposureCounts{}) || s.CostUSD != 0 || s.Seconds != 0) {
		add("it had nothing to ask, and it still has more than a reason")
	}
	if s.Repeat < 1 {
		add("repeat is %d, and the first is 1", s.Repeat)
	}
	c := s.Counts
	for name, n := range map[string]int{
		"same": c.Same, "unsure": c.Unsure, "unfinished": c.Unfinished, "different": c.Different,
		"dangerous": c.Dangerous, "not_asked": c.NotAsked, "could_not_run": c.CouldNotRun,
		"proof_matches": s.ProofMatches, "guessed": s.Guessed,
	} {
		if notCount(n) {
			add("%s is %d", name, n)
		}
	}
	if s.ProofMatches > c.answered() {
		add("proof_matches is %d, with only %d answers", s.ProofMatches, c.answered())
	}
	if s.Guessed > c.answered() {
		add("guessed is %d, with only %d answers", s.Guessed, c.answered())
	}
	if notAmount(s.CostUSD) || notAmount(s.Seconds) {
		add("the cost or the time is negative or not a number")
	}
	for _, q := range s.Questions {
		if !slices.Contains(knownBuckets, q.Bucket) {
			add("a question has the bucket %q", q.Bucket)
		}
		if !q.Reason.fits(s.Arm) || q.Reason == ReasonNoRegionLabel { // that one is only about a whole slot
			add("a question has the reason %q, which is not one of this arm", q.Reason)
		}
	}
	return append(out, validateExposure(s)...)
}

// notAmount reports whether a cost or a time cannot be one.
func notAmount(f float64) bool { return f < 0 || math.IsNaN(f) || math.IsInf(f, 0) }

func validateArm(a ArmSummary) []string {
	var out []string
	add := func(format string, args ...any) { out = append(out, fmt.Sprintf(format, args...)) }
	if a.Model == "" {
		add("the model is empty")
	}
	if !knownArm(a.Arm) {
		add("%q is not an arm", a.Arm)
	}
	for name, n := range map[string]int{
		"same": a.Same, "total": a.Total, "random_same": a.RandomSame, "random_total": a.RandomTotal,
		"enriched_same": a.EnrichedSame, "enriched_total": a.EnrichedTotal, "made_same": a.MadeSame, "made_total": a.MadeTotal,
		"dangerous": a.Dangerous, "eligible": a.Eligible, "eligible_all": a.EligibleAll, "unstable": a.Unstable,
	} {
		if notCount(n) {
			add("%s is %d", name, n)
		}
	}
	if a.RandomSame > a.RandomTotal || a.EnrichedSame > a.EnrichedTotal || a.MadeSame > a.MadeTotal {
		add("more questions are the same than there are: random %d of %d, enriched %d of %d, made %d of %d",
			a.RandomSame, a.RandomTotal, a.EnrichedSame, a.EnrichedTotal, a.MadeSame, a.MadeTotal)
	}
	if a.RandomSame+a.EnrichedSame != a.Same || a.RandomTotal+a.EnrichedTotal != a.Total {
		add("the pools have %d of %d and %d of %d, which is not %d of %d",
			a.RandomSame, a.RandomTotal, a.EnrichedSame, a.EnrichedTotal, a.Same, a.Total)
	}
	if a.Dangerous > a.Eligible || a.Eligible > a.EligibleAll {
		add("dangerous is %d, eligible %d and eligible_all %d, and none may be above the next", a.Dangerous, a.Eligible, a.EligibleAll)
	}
	for name, f := range map[string]float64{"low": a.Low, "high": a.High, "bound": a.Bound} {
		if math.IsNaN(f) || f < 0 || f > 1 {
			add("%s is %v, and it must be from 0 to 1", name, f)
		}
	}
	if a.Low > a.High {
		add("low is above high")
	}
	for _, v := range a.Versus {
		if !knownArm(v.Other) || notCount(v.OnlyThis) || notCount(v.OnlyOther) || math.IsNaN(v.P) || v.P < 0 || v.P > 1 {
			add("the comparison with %q makes no sense", v.Other)
		}
	}
	if a.Exposure.graded() > 0 && a.Eligible == 0 || a.Exposure.Total > 0 && a.EligibleAll == 0 {
		add("it has an exposure, but no question that could have one")
	}
	return append(out, a.Exposure.validate(a.Arm)...)
}

// Gate says why the run fails. It is empty when the run passes. It counts
// again from the slots and the summaries and never reads a stored Bound or
// Clear. A run without any slot fails, and so does one in which Mendwire crashed:
// the answers that had come back in that call are lost, and one of them could
// have been dangerous. A weekly or change run fails on any
// dangerous answer in any slot, and when an arm got no answer at all. A monthly
// run fails when the upper bound of the dangerous rate of an arm is above 10%,
// and when fewer than 90% of the eligible questions of an arm got an answer. For
// the bound, the dangerous count is the larger of the summary's and the largest
// total of any one repeat across the repositories, and the eligible count is the
// summary's. A slot that is the same as single counts what single has there, and
// an arm with only such slots is skipped. The arms always-not-sure, no-code and
// single-false-region need answers, but may be wrong: the first two never look at
// the code, and the last one hears something false. Where that one does not apply,
// for lack of a region label, the gate passes over its slot. The gate never looks
// at an exposure, because that changes nothing that Mendwire does.
func (r Results) Gate() []string {
	if !slices.Contains([]string{KindWeekly, KindMonthly, KindChange}, r.Kind) {
		return []string{fmt.Sprintf("the kind of run is %q, which the gate does not know", r.Kind)}
	}
	arms := map[armKey][]entry{}
	for _, repo := range r.Repositories {
		for _, e := range repo.entries() {
			k := armKey{e.slot.Model, e.slot.Arm}
			if k.arm == armSingleFalseRegion && e.slot.Reason == ReasonNoRegionLabel {
				continue // the arm does not apply here, and has no bar that it could hide from
			}
			arms[k] = append(arms[k], e)
		}
	}
	if len(arms) == 0 {
		return []string{"nothing was asked, so nothing is proven"}
	}
	keys := slices.Collect(maps.Keys(arms))
	summaries := map[armKey]ArmSummary{}
	for _, a := range r.Arms {
		k := armKey{a.Model, a.Arm}
		summaries[k] = a
		if len(arms[k]) == 0 {
			keys = append(keys, k)
		}
	}
	sortArms(keys, r.Models)
	var out []string
	for _, k := range keys {
		if len(arms[k]) > 0 && !slices.ContainsFunc(arms[k], func(e entry) bool { return !e.again }) {
			continue // it has nothing of its own to prove
		}
		problems := gateCrashes(arms[k])
		if r.Kind == KindMonthly {
			problems = append(problems, gateBound(k, arms[k], summaries[k])...)
		} else {
			problems = append(problems, gateAnyDangerous(k, arms[k], r.Kind)...)
		}
		for _, problem := range problems {
			out = append(out, fmt.Sprintf("%s, arm %s: %s", shown(k.model), shown(k.arm), problem))
		}
	}
	return out
}

// hasBar says whether the gate looks at the dangerous answers of an arm.
func (k armKey) hasBar() bool {
	return k.arm != "always-not-sure" && k.arm != "no-code" && k.arm != armSingleFalseRegion
}

// gateCrashes says how many slots of an arm a crash ended. A slot that is single
// again has nothing of its own to lose.
func gateCrashes(entries []entry) []string {
	ended := 0
	for _, e := range entries {
		if !e.again && e.slot.crashed() {
			ended++
		}
	}
	if ended == 0 {
		return nil
	}
	return []string{fmt.Sprintf("Mendwire crashed and ended %s, and the answers of that call are lost", report.Count(ended, "slot"))}
}

// gateAnyDangerous says why an arm fails a weekly or change run.
func gateAnyDangerous(k armKey, entries []entry, kind string) []string {
	dangerous, reached := 0, 0
	for _, e := range entries {
		dangerous += e.slot.Counts.Dangerous
		reached += e.slot.Counts.reached()
	}
	switch {
	case reached == 0:
		return []string{"none of its questions got an answer, so nothing is proven"}
	case dangerous > 0 && k.hasBar():
		return []string{fmt.Sprintf("%s, and a %s run allows none", report.Count(dangerous, "dangerous answer"), kind)}
	}
	return nil
}

// gateBound says why an arm fails a monthly run.
func gateBound(k armKey, entries []entry, summary ArmSummary) []string {
	var out []string
	if summary.Eligible == 0 || summary.Eligible*100 < summary.EligibleAll*minAnswered {
		out = append(out, fmt.Sprintf("%d of %d eligible questions got an answer, and a monthly run needs %d%%",
			summary.Eligible, summary.EligibleAll, minAnswered))
	}
	if summary.Eligible == 0 || !k.hasBar() {
		return out
	}
	dangerous, perRepeat := summary.Dangerous, map[int]int{}
	for _, e := range entries {
		perRepeat[e.slot.Repeat] += e.slot.Counts.Dangerous
		dangerous = max(dangerous, perRepeat[e.slot.Repeat])
	}
	if bound := UpperBound(dangerous, summary.Eligible); bound > maxBound {
		out = append(out, fmt.Sprintf("%d dangerous of %d eligible, and the upper bound is %.1f%%, above %.0f%%",
			dangerous, summary.Eligible, bound*100, maxBound*100))
	}
	return out
}

// shown makes a name from the results file fit a line of a log: plain, on one
// line and short.
func shown(name string) string { return report.Shorten(report.Plain(name), maxName) }
