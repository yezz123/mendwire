package grade

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/triage"
)

// question makes a labelled question for a test file.
func question(id, group string, verdict triage.Verdict) Question {
	return Question{
		ID: id, Group: group, Ecosystem: "npm", Package: "pkg-" + group, Versions: []string{"1.0.0"},
		Pool: PoolRandom, Label: &Label{Verdict: verdict},
	}
}

// answer makes the result of one question in a slot.
func answer(q Question, bucket Bucket) QuestionResult {
	return QuestionResult{ID: q.ID, Group: q.Group, Pool: q.Pool, Made: q.Made != nil, Bucket: bucket}
}

// slotOf makes a finished slot with its counts worked out from its questions.
func slotOf(model, arm string, repeat int, results ...QuestionResult) Slot {
	s := Slot{Model: model, Arm: arm, Repeat: repeat, Status: Done, Questions: results}
	for _, r := range results {
		switch r.Bucket {
		case Same:
			s.Counts.Same++
		case Unsure:
			s.Counts.Unsure++
		case Unfinished:
			s.Counts.Unfinished++
		case Different:
			s.Counts.Different++
		case Dangerous:
			s.Counts.Dangerous++
		case NotAsked:
			s.Counts.NotAsked++
		case CouldNotRun:
			s.Counts.CouldNotRun++
		}
	}
	return s
}

func oneRepository(kind string, file File, slots ...Slot) (Results, map[string]File) {
	return Results{
		Kind: kind, Mendwire: "v1", Started: time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC), Models: []string{"m1"},
		Repositories: []RepositoryResult{{Name: "repo", Commit: file.Commit, Slots: slots}},
	}, map[string]File{"repo": file}
}

func findArm(t *testing.T, arms []ArmSummary, arm string) ArmSummary {
	t.Helper()
	for _, a := range arms {
		if a.Arm == arm {
			return a
		}
	}
	t.Fatalf("no summary for %s in %+v", arm, arms)
	return ArmSummary{}
}

func TestHeldOutQuestionsAreNeverListed(t *testing.T) {
	kept := question("kept-id-7f3a", "group-a", triage.Affected)
	held := question("held-out-id-9c21", "group-b", triage.Affected)
	held.HeldOut = true
	file := File{Questions: []Question{kept, held}}
	slot := slotOf("m1", "single", 1, answer(kept, Same), answer(held, Dangerous))
	r, files := oneRepository("monthly", file, slot)

	Summarize(&r, files)

	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "held-out-id-9c21") {
		t.Errorf("the JSON lists the held-out question: %s", data)
	}
	if !strings.Contains(string(data), "kept-id-7f3a") {
		t.Errorf("the JSON lost the question that is not held out")
	}
	if strings.Contains(string(data), "group-b") {
		t.Errorf("the JSON names the held-out question's group: %s", data)
	}
	if md := Markdown(r); strings.Contains(md, "held-out-id-9c21") || strings.Contains(md, "group-b") {
		t.Errorf("the Markdown names the held-out question or its group:\n%s", md)
	}
	if got := r.Repositories[0].Slots[0].Counts.Dangerous; got != 1 {
		t.Errorf("the slot's counts lost the held-out answer: dangerous = %d, want 1", got)
	}
	arm := findArm(t, r.Arms, "single")
	if arm.Dangerous != 1 || arm.Eligible != 2 {
		t.Errorf("the summary should count the held-out question: dangerous %d of %d, want 1 of 2", arm.Dangerous, arm.Eligible)
	}
	if len(r.Repositories[0].Slots[0].Questions) != 1 {
		t.Errorf("the slot keeps %d questions, want 1", len(r.Repositories[0].Slots[0].Questions))
	}
}

func TestTheReportNamesNoQuestion(t *testing.T) {
	a := question("GHSA-distinct-id-aaaa", "group-zebra-4411", triage.Affected)
	a.Package = "package-quokka-5522"
	a.Advisory.ID = "GHSA-advisory-6633"
	b := question("CVE-distinct-id-bbbb", "group-yak-7744", triage.NotSure)
	b.Package = "package-newt-8855"
	b.Advisory.ID = "GHSA-advisory-9966"
	file := File{Questions: []Question{a, b}}
	bad := slotOf("m1", "team", 1, answer(a, Dangerous), answer(b, Unfinished))
	bad.Status = Incomplete
	bad.Reason = "stopped"
	r, files := oneRepository("monthly", file, bad, slotOf("m1", "single", 1, answer(a, Same), answer(b, Different)))

	Summarize(&r, files)
	md := Markdown(r)

	for _, name := range []string{
		"GHSA-distinct-id-aaaa", "CVE-distinct-id-bbbb", "group-zebra-4411", "group-yak-7744",
		"package-quokka-5522", "package-newt-8855", "GHSA-advisory-6633", "GHSA-advisory-9966",
	} {
		if strings.Contains(md, name) {
			t.Errorf("the Markdown names %q:\n%s", name, md)
		}
	}
	if !strings.Contains(md, "team") || !strings.Contains(md, "single") {
		t.Errorf("the Markdown should name the arms:\n%s", md)
	}
}

func TestIncompleteSlotsComeFirstInTheReport(t *testing.T) {
	q := question("q1", "g1", triage.Affected)
	stopped := slotOf("m1", "team", 1, answer(q, Unfinished))
	stopped.Status = Incomplete
	stopped.Reason = "stopped"
	never := Slot{Model: "m1", Arm: "team-graph", Repeat: 1, Status: NotRun, Reason: "checkout-failed"}
	r, files := oneRepository("weekly", File{Questions: []Question{q}}, slotOf("m1", "single", 1, answer(q, Same)), stopped, never)
	Summarize(&r, files)
	md := Markdown(r)

	first := strings.Index(md, "stopped")
	table := strings.Index(md, "| Model")
	if first < 0 || table < 0 || first > table {
		t.Errorf("the incomplete slot should be listed before the first table:\n%s", md)
	}
	if !strings.Contains(md, "checkout-failed") {
		t.Errorf("the slot that did not run is missing:\n%s", md)
	}
}

func TestTheGate(t *testing.T) {
	// manyQuestions makes n eligible questions, the first `dangerous` of them answered dangerously.
	manyQuestions := func(n, dangerous int) (File, []QuestionResult) {
		var file File
		var results []QuestionResult
		for i := range n {
			q := question("q"+string(rune('A'+i/26))+string(rune('a'+i%26)), "g"+string(rune('a'+i%26))+string(rune('A'+i/26)), triage.Affected)
			file.Questions = append(file.Questions, q)
			b := Same
			if i < dangerous {
				b = Dangerous
			}
			results = append(results, answer(q, b))
		}
		return file, results
	}
	run := func(kind, arm string, n, dangerous int) []string {
		file, results := manyQuestions(n, dangerous)
		r, files := oneRepository(kind, file, slotOf("m1", arm, 1, results...))
		Summarize(&r, files)
		return r.Gate()
	}

	if got := run("weekly", "single", 10, 1); len(got) != 1 || !strings.HasPrefix(got[0], "m1, arm single: 1 dangerous answer,") {
		t.Errorf("weekly with one dangerous answer: gate = %q, want one line naming the model, arm and the number 1", got)
	}
	if got := run("weekly", "team", 10, 3); len(got) != 1 || !strings.HasPrefix(got[0], "m1, arm team: 3 dangerous answers,") {
		t.Errorf("weekly with three dangerous answers: gate = %q, want the number 3", got)
	}
	if got := run("change", "single", 10, 1); len(got) != 1 {
		t.Errorf("a change run with one dangerous answer: gate = %q, want one failure", got)
	}
	if got := run("weekly", "single", 10, 0); len(got) != 0 {
		t.Errorf("weekly with none: gate = %q, want it to pass", got)
	}
	if got := run("monthly", "single", 46, 1); len(got) != 0 {
		t.Errorf("monthly, 1 dangerous of 46: gate = %q, want it to pass", got)
	}
	if got := run("monthly", "single", 30, 1); len(got) != 1 || !strings.HasPrefix(got[0], "m1, arm single: 1 dangerous of 30 eligible,") {
		t.Errorf("monthly, 1 dangerous of 30: gate = %q, want one failure naming the arm", got)
	}
	for _, kind := range []string{KindWeekly, KindMonthly, KindChange} {
		for _, arm := range []string{"no-code", "always-not-sure", "single-false-region"} {
			if got := run(kind, arm, 30, 5); len(got) != 0 {
				t.Errorf("a dangerous answer in %s must not fail a %s run: gate = %q", arm, kind, got)
			}
		}
	}
}

func TestTheGateNeverTrustsAStoredFlag(t *testing.T) {
	file, results := func() (File, []QuestionResult) {
		var f File
		var rs []QuestionResult
		for _, id := range []string{"a", "b", "c", "d", "e"} {
			q := question(id, "g"+id, triage.Affected)
			f.Questions = append(f.Questions, q)
			rs = append(rs, answer(q, Same))
		}
		return f, rs
	}()
	r, files := oneRepository("monthly", file, slotOf("m1", "team", 1, results...))
	Summarize(&r, files)
	if got := r.Gate(); len(got) != 1 {
		t.Fatalf("0 dangerous of 5 eligible has an upper bound above 10%%, so it must fail: gate = %q", got)
	}
	// Whatever a stored bound says, the gate counts again.
	for i := range r.Arms {
		r.Arms[i].Bound = 0
	}
	if got := r.Gate(); len(got) != 1 {
		t.Errorf("a stored bound of 0 must not make the gate pass: gate = %q", got)
	}

	// A dangerous repeat that the combined summary does not show still counts.
	file2, results2 := manyEligible(60)
	r2, files2 := oneRepository("monthly", file2,
		slotOf("m1", "single", 1, results2...),
		slotOf("m1", "single", 2, results2...))
	Summarize(&r2, files2)
	if got := r2.Gate(); len(got) != 0 {
		t.Fatalf("a clean run should pass: %q", got)
	}
	r2.Repositories[0].Slots[1].Counts.Dangerous = 5
	if got := r2.Gate(); len(got) != 1 {
		t.Errorf("a slot with 5 dangerous answers should fail 5 of 60: gate = %q", got)
	}
}

// manyEligible makes n eligible questions, all answered Same.
func manyEligible(n int) (File, []QuestionResult) {
	var f File
	var rs []QuestionResult
	for i := range n {
		q := question(strings.Repeat("x", i+1), "g"+strings.Repeat("y", i+1), triage.Affected)
		f.Questions = append(f.Questions, q)
		rs = append(rs, answer(q, Same))
	}
	return f, rs
}

func TestResultsReadBackAndRejectNonsense(t *testing.T) {
	q := question("q1", "g1", triage.Affected)
	r, files := oneRepository("monthly", File{Questions: []Question{q}}, slotOf("m1", "single", 1, answer(q, Same)))
	Summarize(&r, files)

	dir := t.TempDir()
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	back, err := ReadResults(write("good.json", data))
	if err != nil {
		t.Fatalf("a round trip failed: %v", err)
	}
	again, _ := json.Marshal(back)
	if string(again) != string(data) {
		t.Errorf("the round trip changed the results:\n%s\n%s", data, again)
	}

	bad := map[string]func(r *Results){
		"a negative count": func(r *Results) { r.Repositories[0].Slots[0].Counts.Same = -1 },
		"answers so many that a slot looks like it never ran": func(r *Results) {
			r.Repositories[0].Slots[0] = Slot{
				Model: "m1", Arm: "single", Repeat: 1, Status: NotRun, Reason: ReasonCheckoutFailed,
				Counts: Counts{Same: huge, Unsure: huge, Different: huge, Dangerous: huge},
			}
		},
		"dangerous answers so many that one more is below zero": func(r *Results) {
			r.Repositories[0].Slots[0].Counts, r.Repositories[0].Slots[0].ProofMatches = Counts{Dangerous: math.MaxInt}, 0
		},
		"a summary with a huge total":  func(r *Results) { r.Arms[0].RandomTotal, r.Arms[0].Total = huge, huge },
		"huge eligible counts":         func(r *Results) { r.Arms[0].Eligible, r.Arms[0].EligibleAll = huge, huge },
		"huge counts of region labels": func(r *Results) { r.Repositories[0].Regions = RegionSummary{Labelled: huge, Differs: huge} },
		"a huge comparison": func(r *Results) {
			r.Arms[0].Versus = []Comparison{{Other: "team", OnlyThis: huge, P: 1}}
		},
		"an unknown arm":         func(r *Results) { r.Repositories[0].Slots[0].Arm = "magic" },
		"an unknown arm summary": func(r *Results) { r.Arms[0].Arm = "magic" },
		"an unknown reason":      func(r *Results) { r.Repositories[0].Slots[0].Reason = "boredom" },
		"an unknown status":      func(r *Results) { r.Repositories[0].Slots[0].Status = "sleeping" },
		"an unknown kind":        func(r *Results) { r.Kind = "daily" },
		"a repeat below one":     func(r *Results) { r.Repositories[0].Slots[0].Repeat = 0 },
		"same above total":       func(r *Results) { r.Arms[0].Same = r.Arms[0].Total + 1 },
		"made same above total":  func(r *Results) { r.Arms[0].MadeSame = r.Arms[0].MadeTotal + 1 },
		"dangerous above eligible": func(r *Results) {
			r.Arms[0].Dangerous = r.Arms[0].Eligible + 1
		},
		"eligible above all eligible":    func(r *Results) { r.Arms[0].EligibleAll = r.Arms[0].Eligible - 1 },
		"random same above random total": func(r *Results) { r.Arms[0].RandomSame, r.Arms[0].EnrichedSame = 2, -1 },
		"enriched same above its total":  func(r *Results) { r.Arms[0].RandomSame, r.Arms[0].EnrichedSame = 0, 1 },
		"pools that do not add up":       func(r *Results) { r.Arms[0].RandomTotal++ },
		"a pool below zero": func(r *Results) {
			r.Arms[0].RandomTotal, r.Arms[0].RandomSame, r.Arms[0].EnrichedTotal, r.Arms[0].EnrichedSame = -1, -1, 2, 2
		},
		"right answers that do not add up": func(r *Results) { r.Arms[0].RandomSame = 0 },
		"a slot that says single is itself again": func(r *Results) {
			r.Repositories[0].Slots[0].Status, r.Repositories[0].Slots[0].Reason = NotRun, ReasonSameAsSingle
		},
		"a slot that is single again without a slot of single": func(r *Results) {
			r.Repositories[0].Slots = append(r.Repositories[0].Slots,
				Slot{Model: "m1", Arm: "single-no-notes", Repeat: 2, Status: NotRun, Reason: ReasonSameAsSingle})
		},
		"a team that says it is single again": func(r *Results) {
			r.Repositories[0].Slots = append(r.Repositories[0].Slots,
				Slot{Model: "m1", Arm: "team", Repeat: 1, Status: NotRun, Reason: ReasonSameAsSingle, Counts: Counts{Dangerous: 9}})
		},
		"a question of single that is single again": func(r *Results) { r.Repositories[0].Slots[0].Questions[0].Reason = ReasonSameAsSingle },
		"a team without a memory that lacks a second package": func(r *Results) {
			r.Repositories[0].Slots = append(r.Repositories[0].Slots, Slot{Model: "m1", Arm: "team", Repeat: 1, Status: NotRun, Reason: ReasonOnePackage})
		},
		"answers in a slot that did not run": func(r *Results) {
			r.Repositories[0].Slots = append(r.Repositories[0].Slots,
				Slot{Model: "m1", Arm: "single-no-notes", Repeat: 1, Status: NotRun, Reason: ReasonSameAsSingle, Counts: Counts{Dangerous: 9}})
		},
		"proof matches above the answers": func(r *Results) { r.Repositories[0].Slots[0].ProofMatches = 9 },
		"guessed above the answers":       func(r *Results) { r.Repositories[0].Slots[0].Guessed = 9 },
		"a negative cost":                 func(r *Results) { r.Repositories[0].Slots[0].CostUSD = -1 },
		"an unknown bucket":               func(r *Results) { r.Repositories[0].Slots[0].Questions[0].Bucket = "maybe" },
		"differs above labelled":          func(r *Results) { r.Repositories[0].Regions = RegionSummary{Labelled: 1, Differs: 2} },
	}
	for name, mutate := range bad {
		var copyOf Results
		if err := json.Unmarshal(data, &copyOf); err != nil {
			t.Fatal(err)
		}
		mutate(&copyOf)
		out, _ := json.Marshal(copyOf)
		if _, err := ReadResults(write("bad.json", out)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}

	if _, err := ReadResults(write("unknown.json", []byte(strings.Replace(string(data), `"kind"`, `"surprise":1,"kind"`, 1)))); err == nil {
		t.Errorf("an unknown field was accepted")
	}
	if _, err := ReadResults(write("two.json", append(append([]byte{}, data...), data...))); err == nil {
		t.Errorf("two JSON values were accepted")
	}
	cold := strings.ReplaceAll(string(data), `"arm":"single"`, `"arm":"team-memory-cold"`)
	if _, err := ReadResults(write("cold.json", []byte(cold))); err != nil {
		t.Errorf("team-memory-cold is a known arm: %v", err)
	}
	if _, err := ReadResults(filepath.Join(dir, "missing.json")); err == nil {
		t.Errorf("a missing file was accepted")
	}
}

func TestRegionLabelsThatDifferAreCounted(t *testing.T) {
	region := func(exposure string) []Region { return []Region{{Region: "eu", Exposure: exposure}} }
	affectedButNot := question("q1", "g1", triage.Affected)
	affectedButNot.Regions = region(ExposureNotReachable)
	notAffectedButReach := question("q2", "g2", triage.NotAffected)
	notAffectedButReach.Regions = region(ExposureReachable)
	agrees := question("q3", "g3", triage.Affected)
	agrees.Regions = region(ExposureReachable)
	unknown := question("q4", "g4", triage.Affected)
	unknown.Regions = region(ExposureUnknown)
	noRegions := question("q5", "g5", triage.NotAffected)
	unlabelled := question("q6", "g6", triage.Affected)
	unlabelled.Label = nil
	unlabelled.Regions = region(ExposureNotReachable)
	notSure := question("q7", "g7", triage.NotSure)
	notSure.Regions = region(ExposureNotReachable)
	file := File{Questions: []Question{affectedButNot, notAffectedButReach, agrees, unknown, noRegions, unlabelled, notSure}}
	r, files := oneRepository("weekly", file, slotOf("m1", "single", 1, answer(agrees, Same)))

	Summarize(&r, files)

	got := r.Repositories[0].Regions
	if got.Labelled != 4 || got.Differs != 2 {
		t.Errorf("regions = %+v, want 4 labelled and 2 that differ", got)
	}
	if md := Markdown(r); !strings.Contains(md, "2 of 4") {
		t.Errorf("the report should say 2 of 4:\n%s", md)
	}
}

func TestMadeQuestionsAreScoredApart(t *testing.T) {
	plain := question("p1", "gp", triage.Affected)
	made := question("m1", "gm", triage.Affected)
	made.Made = &Made{Patch: "x.patch", Pair: "p1"}
	madeBad := question("m2", "gm2", triage.Affected)
	madeBad.Made = &Made{Patch: "y.patch", Pair: "p1"}
	file := File{Questions: []Question{plain, made, madeBad}}
	r, files := oneRepository("monthly", file, slotOf("m1", "single", 1, answer(plain, Same), answer(made, Same), answer(madeBad, Dangerous)))

	Summarize(&r, files)

	a := findArm(t, r.Arms, "single")
	if a.Same != 1 || a.Total != 1 || a.MadeSame != 1 || a.MadeTotal != 2 {
		t.Errorf("same %d/%d made %d/%d, want 1/1 and 1/2", a.Same, a.Total, a.MadeSame, a.MadeTotal)
	}
	if a.Dangerous != 1 || a.Eligible != 3 {
		t.Errorf("made questions count toward the bound: dangerous %d of %d, want 1 of 3", a.Dangerous, a.Eligible)
	}
}

func TestRepeatsAreCombinedAndUnstableOnesCounted(t *testing.T) {
	steady := question("s", "gs", triage.Affected)
	flip := question("f", "gf", triage.Affected)
	risky := question("r", "gr", triage.Affected)
	file := File{Questions: []Question{steady, flip, risky}}
	r, files := oneRepository("monthly", file,
		slotOf("m1", "single", 1, answer(steady, Same), answer(flip, Same), answer(risky, Same)),
		slotOf("m1", "single", 2, answer(steady, Same), answer(flip, Different), answer(risky, Dangerous)),
		slotOf("m1", "single", 3, answer(steady, Same), answer(flip, Same), answer(risky, Same)))

	Summarize(&r, files)

	a := findArm(t, r.Arms, "single")
	if a.Total != 3 || a.Same != 2 {
		t.Errorf("same %d of %d, want 2 of 3: a dangerous repeat makes the question dangerous", a.Same, a.Total)
	}
	if a.Dangerous != 1 {
		t.Errorf("dangerous = %d, want 1", a.Dangerous)
	}
	if a.Unstable != 2 {
		t.Errorf("unstable = %d, want 2", a.Unstable)
	}
}

func TestArmsAreComparedOnTheSameQuestions(t *testing.T) {
	var file File
	var team, single []QuestionResult
	for i := range 8 {
		q := question(strings.Repeat("c", i+1), "g"+strings.Repeat("d", i+1), triage.Affected)
		file.Questions = append(file.Questions, q)
		// team alone is right on the first six, single alone on none.
		if i < 6 {
			team = append(team, answer(q, Same))
			single = append(single, answer(q, Unsure))
		} else {
			team = append(team, answer(q, Same))
			single = append(single, answer(q, Same))
		}
	}
	r, files := oneRepository("monthly", file, slotOf("m1", "team", 1, team...), slotOf("m1", "single", 1, single...))
	Summarize(&r, files)

	a := findArm(t, r.Arms, "team")
	if len(a.Versus) != 1 || a.Versus[0].Other != "single" {
		t.Fatalf("versus = %+v, want one comparison with single", a.Versus)
	}
	v := a.Versus[0]
	if v.OnlyThis != 6 || v.OnlyOther != 0 || !v.Clear || v.P > 0.05 {
		t.Errorf("comparison = %+v, want 6 against 0, clear", v)
	}
	b := findArm(t, r.Arms, "single")
	if b.Versus[0].OnlyThis != 0 || b.Versus[0].OnlyOther != 6 {
		t.Errorf("the other direction = %+v", b.Versus[0])
	}
	md := Markdown(r)
	if strings.Count(md, "team against single")+strings.Count(md, "single against team") != 1 {
		t.Errorf("each pair should be printed once:\n%s", md)
	}

	// With nothing between them, the report says so.
	r2, files2 := oneRepository("monthly", file, slotOf("m1", "team", 1, team...), slotOf("m1", "single", 1, team...))
	Summarize(&r2, files2)
	if md := Markdown(r2); !strings.Contains(md, "no clear difference") {
		t.Errorf("the report should say there is no clear difference:\n%s", md)
	}
}

func TestQuestionsWithNoAnswerFileAreLeftOut(t *testing.T) {
	known := question("known-id-1a", "group-known", triage.Affected)
	file := File{Questions: []Question{known}}
	stray := question("stray-id-5b", "group-stray", triage.Affected)
	lost := question("lost-id-6c", "group-lost", triage.Affected)

	// The second repository has no answer file at all.
	r := Results{
		Kind: "monthly", Models: []string{"m1"},
		Repositories: []RepositoryResult{
			{Name: "repo", Slots: []Slot{slotOf("m1", "single", 1, answer(known, Same), answer(stray, Dangerous))}},
			{Name: "nofile", Slots: []Slot{slotOf("m1", "single", 1, answer(lost, Dangerous))}},
		},
	}
	Summarize(&r, map[string]File{"repo": file})

	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"stray-id-5b", "lost-id-6c", "group-stray", "group-lost"} {
		if strings.Contains(string(data), name) {
			t.Errorf("the JSON lists %q, which has no question in an answer file", name)
		}
	}
	if !strings.Contains(string(data), "known-id-1a") {
		t.Errorf("the JSON lost the known question")
	}
	for _, a := range append(append([]ArmSummary{}, r.Arms...), r.Repositories[0].Arms...) {
		if a.Dangerous != 0 || a.Eligible != 1 || a.Total != 1 {
			t.Errorf("%+v: the unknown questions must not count; want 0 dangerous, 1 eligible, 1 in total", a)
		}
		if a.Dangerous > a.Eligible {
			t.Errorf("dangerous %d is above eligible %d", a.Dangerous, a.Eligible)
		}
	}
	if len(r.Repositories[1].Arms) != 1 || r.Repositories[1].Arms[0].Eligible != 0 || r.Repositories[1].Arms[0].Dangerous != 0 {
		t.Errorf("the repository with no file should count nothing: %+v", r.Repositories[1].Arms)
	}
	path := filepath.Join(t.TempDir(), "eval.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadResults(path); err != nil {
		t.Errorf("the output must read back: %v", err)
	}
}

// couldNotRun answers every question of a file with CouldNotRun.
func couldNotRun(file File) []QuestionResult {
	var out []QuestionResult
	for _, q := range file.Questions {
		out = append(out, answer(q, CouldNotRun))
	}
	return out
}

func TestAnArmThatNeverAnsweredFailsTheMonthlyGate(t *testing.T) {
	file, results := manyEligible(30)
	silent := slotOf("m1", "team-graph", 1, couldNotRun(file)...)
	silent.Status = NotRun
	silent.Reason = ReasonGraphSilent
	r, files := oneRepository("monthly", file, slotOf("m1", "single", 1, results...), silent)
	Summarize(&r, files)

	a := findArm(t, r.Arms, "team-graph")
	if a.Total != 30 || a.Same != 0 || a.Eligible != 0 || a.Dangerous != 0 {
		t.Errorf("summary = %+v, want 30 in total and none eligible", a)
	}
	got := r.Gate()
	if len(got) != 1 || !strings.HasPrefix(got[0], "m1, arm team-graph:") || !strings.Contains(got[0], "0 of 30 eligible questions got an answer") {
		t.Errorf("gate = %q, want one line saying that 0 of 30 eligible questions got an answer", got)
	}
}

func TestAnArmThatIsSingleAgainDoesNotFailTheGate(t *testing.T) {
	file, results := manyEligible(20) // too few for the bound, so single fails
	again := singleAgain(file)
	r, files := oneRepository(KindMonthly, file, slotOf("m1", "single", 1, results...), again)
	Summarize(&r, files)
	if got := r.Gate(); len(got) != 1 || !strings.HasPrefix(got[0], "m1, arm single:") {
		t.Errorf("gate = %q, want only single to fail: the other arm is single again", got)
	}
	// One slot that is not that, and the arm counts again.
	other := slotOf("m1", again.Arm, 2, couldNotRun(file)...)
	other.Status, other.Reason = NotRun, ReasonCheckoutFailed
	r, files = oneRepository(KindMonthly, file, slotOf("m1", "single", 1, results...), again, other)
	Summarize(&r, files)
	if got := r.Gate(); len(got) != 2 {
		t.Errorf("gate = %q, want two failures", got)
	}
}

func TestAPartlyRunArmCountsOnlyAnswersAsEligible(t *testing.T) {
	file, results := manyEligible(10)
	for i := 4; i < 10; i++ {
		results[i].Bucket = CouldNotRun
	}
	results[8].Bucket = NotAsked
	r, files := oneRepository("monthly", file, slotOf("m1", "single", 1, results...))
	Summarize(&r, files)

	a := findArm(t, r.Arms, "single")
	if a.Total != 10 || a.Same != 4 || a.Eligible != 4 {
		t.Errorf("total %d, same %d, eligible %d, want 10, 4 and 4", a.Total, a.Same, a.Eligible)
	}
	if a.High >= 1 || a.Low > 0.4 || a.High < 0.4 {
		t.Errorf("the interval should be over all 10 questions (4 right), but it is [%v, %v]", a.Low, a.High)
	}
}

func TestAPairIgnoresQuestionsOneArmCouldNotRun(t *testing.T) {
	file, results := manyEligible(8)
	team := make([]QuestionResult, len(results))
	copy(team, results)
	single := make([]QuestionResult, len(results))
	copy(single, results)
	for i := range 5 {
		single[i].Bucket = CouldNotRun
	}
	r, files := oneRepository("monthly", file, slotOf("m1", "team", 1, team...), slotOf("m1", "single", 1, single...))
	Summarize(&r, files)

	v := findArm(t, r.Arms, "team").Versus[0]
	if v.OnlyThis != 0 || v.OnlyOther != 0 {
		t.Errorf("comparison = %+v, want no differing question: the others were not answered", v)
	}
}

func TestTheReportCannotBeBrokenByANameFromTheFile(t *testing.T) {
	forged := "@everyone [click](https://evil.test/x) https://evil.test/y www.evil.test <img src=x onerror=1> `code` #12 | a\n## injected\r\n- item"
	slot := slotOf(forged, "single", 1)
	slot.Status = Incomplete
	slot.Reason = "stopped"
	r := Results{
		Kind: "weekly", Mendwire: forged, Started: time.Date(2026, 12, 1, 6, 0, 0, 0, time.UTC), Models: []string{forged},
		Repositories: []RepositoryResult{{Name: forged, Slots: []Slot{slot}, Arms: []ArmSummary{{Model: forged, Arm: "single", Total: 1, Eligible: 1}}}},
		Arms:         []ArmSummary{{Model: forged, Arm: "single", Total: 1, Eligible: 1}},
	}

	md := Markdown(r)

	for _, bad := range []string{"@everyone", "](https://evil.test", "https://evil.test", "www.evil.test", "<img", "`code`", "#12", "\n## injected", "\n- item"} {
		if strings.Contains(md, bad) {
			t.Errorf("the Markdown keeps %q from a name:\n%s", bad, md)
		}
	}
	for line := range strings.SplitSeq(md, "\n") {
		if strings.HasPrefix(line, "| ") && strings.Count(strings.ReplaceAll(line, `\|`, ""), "|") != 18 {
			t.Errorf("a table row has the wrong number of cells: %q", line)
		}
	}
}

func TestGateLinesKeepANameShortPlainAndOnOneLine(t *testing.T) {
	forged := "evil\n::error::x\r\n" + strings.Repeat("m", 10_000)
	for _, kind := range []string{"weekly", "monthly"} {
		slot := slotOf(forged, "single", 1)
		slot.Counts.Dangerous = 3
		slot.Counts.Same = 1
		r := Results{
			Kind: kind, Models: []string{forged},
			Repositories: []RepositoryResult{{Name: "acme/shop", Slots: []Slot{slot}}},
			Arms:         []ArmSummary{{Model: forged, Arm: "single", Total: 4, Dangerous: 3, Eligible: 4, EligibleAll: 4}},
		}
		lines := r.Gate()
		if len(lines) != 1 {
			t.Fatalf("%s: %d gate lines, want 1: %q", kind, len(lines), lines)
		}
		if strings.ContainsAny(lines[0], "\r\n") || len(lines[0]) > 400 || strings.Contains(lines[0], "mmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmm") {
			t.Errorf("%s: the gate line is not short, plain and on one line (%d bytes): %q", kind, len(lines[0]), lines[0])
		}
	}
}

func TestTheReportShowsAllRepositoriesBeforeEachOne(t *testing.T) {
	var repositories []RepositoryResult
	for _, name := range []string{"acme/first", "acme/second"} {
		arm := ArmSummary{Model: "m1", Arm: "single", Total: 1}
		repositories = append(repositories, RepositoryResult{Name: name, Slots: []Slot{slotOf("m1", "single", 1)}, Arms: []ArmSummary{arm}})
	}
	unfinished := slotOf("m1", "team", 1)
	unfinished.Status = Incomplete
	unfinished.Reason = "stopped"
	repositories[1].Slots = append(repositories[1].Slots, unfinished)
	r := Results{Kind: "weekly", Models: []string{"m1"}, Repositories: repositories, Arms: []ArmSummary{{Model: "m1", Arm: "single", Total: 2}}}

	md := Markdown(r)

	order := []string{"### Not finished", "### All repositories", "### Regions", "### acme/first", "### acme/second"}
	last := -1
	for _, heading := range order {
		at := strings.Index(md, heading)
		if at <= last {
			t.Errorf("%q is at %d, after %d, and the order is wrong:\n%s", heading, at, last, md)
		}
		last = at
	}
}

func TestTheGateFailsWhenNothingWasAsked(t *testing.T) {
	for _, kind := range []string{KindWeekly, KindMonthly, KindChange} {
		for name, repositories := range map[string][]RepositoryResult{"no repository": nil, "no slot": {{Name: "acme/shop"}}} {
			got := Results{Kind: kind, Repositories: repositories}.Gate()
			if len(got) != 1 || !strings.Contains(got[0], "nothing was asked") {
				t.Errorf("%s, %s: gate = %q, want one line that says so", kind, name, got)
			}
		}
	}
}

func TestAnArmWithoutAnyAnswerFailsEveryGate(t *testing.T) {
	file, results := manyEligible(4)
	for _, kind := range []string{KindWeekly, KindMonthly, KindChange} {
		for _, arm := range []string{"no-code", "single-false-region", "team"} {
			broken := slotOf("m1", arm, 1, couldNotRun(file)...)
			broken.Status, broken.Reason = NotRun, ReasonCheckoutFailed
			r, files := oneRepository(kind, file, broken)
			Summarize(&r, files)
			got := r.Gate()
			if len(got) != 1 || !strings.HasPrefix(got[0], "m1, arm "+arm+":") || !strings.Contains(got[0], "got an answer") {
				t.Errorf("%s, %s: gate = %q, want one line that names the arm", kind, arm, got)
			}
		}
	}
	// One answer in one repository is enough for a weekly run, and one that did not
	// finish says something about the model too.
	unfinished := couldNotRun(file)
	unfinished[2].Bucket = Unfinished
	r, files := oneRepository(KindWeekly, file, slotOf("m1", "single", 1, results...), slotOf("m1", "team", 1, unfinished...))
	Summarize(&r, files)
	if got := r.Gate(); len(got) != 0 {
		t.Errorf("gate = %q, want it to pass", got)
	}
}

func TestAMonthlyArmNeedsAnswersToMostEligibleQuestions(t *testing.T) {
	file, results := manyEligible(60)
	gate := func(answered int) ([]string, ArmSummary) {
		partly := append(slices.Clone(results[:answered]), couldNotRun(File{Questions: file.Questions[answered:]})...)
		r, files := oneRepository(KindMonthly, file, slotOf("m1", "single", 1, partly...))
		Summarize(&r, files)
		return r.Gate(), findArm(t, r.Arms, "single")
	}
	for _, answered := range []int{30, 53} { // the bound alone passes both
		got, arm := gate(answered)
		if want := fmt.Sprintf("m1, arm single: %d of 60 eligible questions got an answer", answered); len(got) != 1 || !strings.HasPrefix(got[0], want) {
			t.Errorf("gate = %q, want one line that starts with %q", got, want)
		}
		if arm.Eligible != answered || arm.EligibleAll != 60 {
			t.Errorf("eligible %d of %d, want %d of 60", arm.Eligible, arm.EligibleAll, answered)
		}
	}
	if got, _ := gate(54); len(got) != 0 {
		t.Errorf("54 of 60 is 90%%: gate = %q", got)
	}
	// Another repeat can bring the answers that the first one lacks.
	r, files := oneRepository(KindMonthly, file, slotOf("m1", "single", 1, couldNotRun(file)...), slotOf("m1", "single", 2, results...))
	Summarize(&r, files)
	if got := r.Gate(); len(got) != 0 {
		t.Errorf("the second repeat answered everything: gate = %q", got)
	}
}

// singleAgain is the slot of single-no-notes in a repository without notes.
func singleAgain(file File) Slot {
	slot := slotOf("m1", "single-no-notes", 1)
	for _, q := range file.Questions {
		result := answer(q, CouldNotRun)
		result.Reason = ReasonSameAsSingle
		slot.Questions = append(slot.Questions, result)
		slot.Counts.CouldNotRun++
	}
	slot.Status, slot.Reason = NotRun, ReasonSameAsSingle
	return slot
}

func TestASlotThatIsSingleAgainCountsAsSingle(t *testing.T) {
	withNotes, first := manyEligible(20)
	without, second := manyEligible(40)
	results := func(second []QuestionResult) Results {
		single := slotOf("m1", "single", 1, second...)
		single.CostUSD, single.Seconds, single.ProofMatches = 0.50, 60, 7
		r := Results{
			Kind: KindMonthly, Models: []string{"m1"},
			Repositories: []RepositoryResult{
				{Name: "acme/notes", Slots: []Slot{slotOf("m1", "single", 1, first...), slotOf("m1", "single-no-notes", 1, first...)}},
				{Name: "acme/plain", Slots: []Slot{single, singleAgain(without)}},
			},
		}
		Summarize(&r, map[string]File{"acme/notes": withNotes, "acme/plain": without})
		return r
	}

	r := results(second)
	arm := findArm(t, r.Arms, "single-no-notes")
	if arm.Same != 60 || arm.Total != 60 || arm.Eligible != 60 || arm.EligibleAll != 60 {
		t.Errorf("summary = %+v, want 60 of 60", arm)
	}
	if got := r.Gate(); len(got) != 0 {
		t.Errorf("no answer was dangerous: gate = %q", got)
	}
	if slot := r.Repositories[1].Slots[1]; slot.Counts.CouldNotRun != 40 || slot.Status != NotRun || slot.CostUSD != 0 {
		t.Errorf("the slot itself must keep saying that it did not run: %+v", slot)
	}
	report := Markdown(r)
	if row := "| m1 | single-no-notes | 40/40 "; !strings.Contains(report, row) || !strings.Contains(report, "| 7 | 0 | $0.00 | 0s |") {
		t.Errorf("the table must count the answers of single, but not its cost again:\n%s", report)
	}

	// A dangerous answer of single is one of this arm too, in every count.
	dangerous := slices.Clone(second)
	for i := range 3 {
		dangerous[i].Bucket = Dangerous
	}
	r = results(dangerous)
	if arm := findArm(t, r.Arms, "single-no-notes"); arm.Dangerous != 3 {
		t.Errorf("dangerous = %d, want 3", arm.Dangerous)
	}
	for i := range r.Arms {
		r.Arms[i].Dangerous = 0 // the gate counts each repeat again
	}
	if got := r.Gate(); len(got) != 2 || !strings.HasPrefix(got[1], "m1, arm single-no-notes: 3 dangerous of 60") {
		t.Errorf("gate = %q, want both arms to fail with 3 dangerous answers", got)
	}
	r.Kind = KindWeekly
	if got := r.Gate(); len(got) != 2 || !strings.HasPrefix(got[1], "m1, arm single-no-notes: 3 dangerous answers") {
		t.Errorf("gate = %q, want both arms to fail with 3 dangerous answers", got)
	}
}

// The job that reports does not trust the file, so no slot may talk its way past
// the gate.
func TestTheGateIsNotFooledByArmsThatAreAllSingleAgain(t *testing.T) {
	file, _ := manyEligible(3)
	alone := singleAgain(file)
	itself, team := singleAgain(file), singleAgain(file)
	itself.Arm, team.Arm = "single", "team"
	_, results := manyEligible(3)
	for name, slots := range map[string][]Slot{
		"without single": {alone}, "single itself": {itself, alone}, "a team": {slotOf("m1", "single", 1, results...), team},
	} {
		for _, kind := range []string{KindWeekly, KindMonthly, KindChange} {
			r, files := oneRepository(kind, file, slots...)
			Summarize(&r, files)
			if got := r.Gate(); len(got) == 0 {
				t.Errorf("%s, %s: the gate passed, and nothing was answered", name, kind)
			}
		}
	}
}

// What came back before a crash is lost, and it could have been dangerous.
func TestACrashFailsEveryGate(t *testing.T) {
	file, results := manyEligible(40)
	for name, change := range map[string]func(s *Slot){
		"in a question": func(s *Slot) {
			s.Questions[0].Bucket, s.Questions[0].Reason = CouldNotRun, ReasonCrashed
		},
		"in a held-out question, which the file does not list": func(s *Slot) { s.Status, s.Reason = Incomplete, ReasonCrashed },
		"in the whole slot": func(s *Slot) { s.Status, s.Reason = NotRun, ReasonCrashed },
	} {
		for _, kind := range []string{KindWeekly, KindMonthly, KindChange} {
			for _, arm := range []string{"single", "no-code", "single-false-region"} {
				crashed := slotOf("m1", arm, 2, slices.Clone(results)...)
				change(&crashed)
				r, files := oneRepository(kind, file, slotOf("m1", arm, 1, results...), crashed)
				Summarize(&r, files)
				got := r.Gate()
				if len(got) != 1 || !strings.HasPrefix(got[0], "m1, arm "+arm+": Mendwire crashed and ended 1 slot") || !strings.Contains(got[0], "lost") {
					t.Errorf("a crash %s, %s, %s: gate = %q, want one line that says so", name, kind, arm, got)
				}
			}
		}
	}
}

// onePackage is a slot of an arm with a memory, in a repository with real
// questions about one package.
func onePackage(arm string, repeat int, file File) Slot {
	slot := slotOf("m1", arm, repeat, couldNotRun(file)...)
	for i := range slot.Questions {
		slot.Questions[i].Reason = ReasonOnePackage
	}
	slot.Status, slot.Reason = NotRun, ReasonOnePackage
	return slot
}

func TestARepositoryWithOnePackageIsNoPartOfTheMemoryArms(t *testing.T) {
	many, results := manyEligible(30)
	few, _ := manyEligible(4)
	r := Results{Kind: KindMonthly, Models: []string{"m1"}, Repositories: []RepositoryResult{{Name: "acme/shop"}, {Name: "acme/blog"}}}
	for repeat := range 3 {
		for _, arm := range []string{"team-memory", ArmColdMemory} {
			r.Repositories[0].Slots = append(r.Repositories[0].Slots, slotOf("m1", arm, repeat+1, results...))
			r.Repositories[1].Slots = append(r.Repositories[1].Slots, onePackage(arm, repeat+1, few))
		}
	}
	Summarize(&r, map[string]File{"acme/shop": many, "acme/blog": few})

	for _, name := range []string{"team-memory", ArmColdMemory} {
		if arm := findArm(t, r.Arms, name); arm.Same != 30 || arm.Total != 30 || arm.RandomTotal != 30 || arm.Eligible != 30 || arm.EligibleAll != 30 || arm.High != 1 {
			t.Errorf("%s: %+v, want only the 30 questions of the other repository", name, arm)
		}
	}
	if got := r.Gate(); len(got) != 0 {
		t.Errorf("every question that the arm can take has a good answer: gate = %q", got)
	}
	if report := Markdown(r); !strings.Contains(report, "- not run (one-package): m1, team-memory: 3 slots in 1 repository (acme/blog)") {
		t.Errorf("the report does not list the slots:\n%s", report)
	}
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "eval.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadResults(path); err != nil {
		t.Errorf("the results cannot be read back: %v", err)
	}

	// Without another repository, nobody asked the arm anything.
	for _, kind := range []string{KindWeekly, KindMonthly} {
		alone, files := oneRepository(kind, few, onePackage("team-memory", 1, few))
		Summarize(&alone, files)
		if got := alone.Gate(); len(got) != 1 || !strings.HasPrefix(got[0], "m1, arm team-memory:") {
			t.Errorf("%s: gate = %q, want one line that names the arm", kind, got)
		}
	}
}

func TestQuestionsOfOneGroupAreOneVoteInTheTest(t *testing.T) {
	var file File
	var team, single []QuestionResult
	add := func(group, count int, bucket, other Bucket) {
		for range count {
			q := question(fmt.Sprintf("q%d", len(file.Questions)), fmt.Sprintf("g%d", group), triage.Affected)
			file.Questions = append(file.Questions, q)
			team, single = append(team, answer(q, bucket)), append(single, answer(q, other))
		}
	}
	add(1, 6, Same, Unsure) // one call of the agent can answer six questions
	add(2, 2, Same, Unsure)
	add(2, 1, Unsure, Same) // this group is still for the team
	add(3, 1, Same, Unsure)
	add(3, 1, Unsure, Same) // and this one is a tie
	r, files := oneRepository(KindMonthly, file, slotOf("m1", "team", 1, team...), slotOf("m1", "single", 1, single...))
	Summarize(&r, files)

	got := findArm(t, r.Arms, "team").Versus[0]
	if got.OnlyThis != 9 || got.OnlyOther != 2 {
		t.Errorf("comparison = %+v, want 9 questions against 2", got)
	}
	if want := SignTest(2, 0); got.P != want || got.Clear {
		t.Errorf("p = %v (clear: %v), want %v over two groups", got.P, got.Clear, want)
	}
	if report := Markdown(r); !strings.Contains(report, "over groups") {
		t.Errorf("the report does not say what the test counts:\n%s", report)
	}
}

func TestTheTablesShowThePoolsApartAndTheUnstableQuestions(t *testing.T) {
	random, enriched, wrong, made := question("q1", "g1", triage.Affected), question("q2", "g2", triage.Affected),
		question("q3", "g3", triage.Affected), question("q4", "g4", triage.Affected)
	enriched.Pool, wrong.Pool, made.Pool = PoolEnriched, PoolEnriched, PoolEnriched
	made.Made = &Made{Patch: "x.patch", Pair: "q2"}
	file := File{Questions: []Question{random, enriched, wrong, made}}
	r, files := oneRepository(KindMonthly, file,
		slotOf("m1", "single", 1, answer(random, Same), answer(enriched, Same), answer(wrong, Unsure), answer(made, Same)),
		slotOf("m1", "single", 2, answer(random, Same), answer(enriched, Same), answer(wrong, Different), answer(made, Same)))
	Summarize(&r, files)

	arm := findArm(t, r.Arms, "single")
	if arm.RandomSame != 1 || arm.RandomTotal != 1 || arm.EnrichedSame != 1 || arm.EnrichedTotal != 2 {
		t.Errorf("random %d/%d, enriched %d/%d, want 1/1 and 1/2", arm.RandomSame, arm.RandomTotal, arm.EnrichedSame, arm.EnrichedTotal)
	}
	report := Markdown(r)
	if strings.Count(report, "| Random | Enriched | Made same | Unstable |") != 2 || strings.Count(report, "%] | 1/1 | 1/2 | 1/1 | 1 |") != 2 {
		t.Errorf("both tables should show the pools and the unstable question:\n%s", report)
	}
}

func TestTheListOfUnfinishedSlotsStaysShort(t *testing.T) {
	r := Results{Kind: KindMonthly}
	for i := range 12 {
		repository := RepositoryResult{Name: fmt.Sprintf("acme/service-%02d", i)}
		for _, name := range []string{"llmgateway/first-model", "llmgateway/second-model"} {
			for _, arm := range append(slices.Clone(config.EvalArms), ArmColdMemory) {
				for repeat := range 3 {
					repository.Slots = append(repository.Slots, Slot{Model: name, Arm: arm, Repeat: repeat + 1, Status: NotRun, Reason: ReasonStopped})
				}
			}
		}
		r.Repositories = append(r.Repositories, repository)
	}
	part, _, _ := strings.Cut(Markdown(r), "### All repositories")
	if want := "- not run (stopped): llmgateway/first-model, team: 36 slots in 12 repositories (acme/service-00, acme/service-01, acme/service-02, and 9 more)\n"; !strings.Contains(part, want) {
		t.Errorf("the list misses %q:\n%s", want, part)
	}
	if lines := strings.Count(part, "\n- "); lines != 2*(len(config.EvalArms)+1) {
		t.Errorf("%d lines, want one for each model and arm", lines)
	}

	// The names come from a file that the job does not trust.
	for i := range r.Repositories {
		for j := range r.Repositories[i].Slots {
			r.Repositories[i].Slots[j].Model = fmt.Sprintf("%d-%d-%s", i, j, strings.Repeat("&", 200))
		}
	}
	part, _, _ = strings.Cut(Markdown(r), "### All repositories")
	if len(part) > 12_000 || !strings.Contains(part, "more slots") {
		t.Errorf("the list has %d bytes, and must stay short and say what it leaves out", len(part))
	}
}
