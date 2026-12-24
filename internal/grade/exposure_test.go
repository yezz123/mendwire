package grade

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/triage"
)

// inRegions adds region labels to a question, as pairs of a name and an exposure.
func inRegions(q Question, labels ...string) Question {
	for i := 0; i < len(labels); i += 2 {
		q.Regions = append(q.Regions, Region{Region: labels[i], Exposure: labels[i+1]})
	}
	return q
}

// knownRegions are the texts about two made-up regions.
var knownRegions = []RegionNotes{{Name: "north", Text: "The shop is open to all visitors."}, {Name: "south", Text: "Only our own staff can open the shop here."}}

// said is the result of a question that the agent answered, with what it said
// about regions, as pairs of a name and an exposure.
func said(q Question, bucket Bucket, exposures ...string) QuestionResult {
	result := answer(q, bucket)
	var all triage.Exposures
	for i := 0; i < len(exposures); i += 2 {
		all = append(all, triage.Exposure{Region: exposures[i], Exposure: triage.Exposed(exposures[i+1])})
	}
	result.Exposure = q.JudgeExposure(all)
	return result
}

func TestAnExposureIsComparedWithItsLabel(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		label, got string
		want       Bucket
	}{
		{ExposureReachable, "reachable", Same},
		{ExposureReachable, "unknown", Unsure},
		{ExposureReachable, "not reachable", Dangerous},
		{ExposureNotReachable, "not reachable", Same},
		{ExposureNotReachable, "unknown", Unsure},
		{ExposureNotReachable, "reachable", Different},
	} {
		q := inRegions(question("q1", "g1", triage.Affected), "north", tt.label)
		if got := said(q, Same, "North", tt.got).Exposure; !reflect.DeepEqual(got, []RegionResult{{Region: "north", Bucket: tt.want}}) {
			t.Errorf("%s where the label says %s is %+v, want %s", tt.got, tt.label, got, tt.want)
		}
	}
	unknown := inRegions(question("q1", "g1", triage.Affected), "north", ExposureUnknown)
	if got := said(unknown, Same, "north", "not reachable").Exposure; got != nil {
		t.Errorf("the labellers did not know either, and the agent got %+v", got)
	}
	harmless := inRegions(question("q1", "g1", triage.NotAffected), "north", ExposureReachable)
	if got := said(harmless, Different, "north", "not reachable").Exposure; got != nil {
		t.Errorf("a right answer to this question has no exposure, and the agent got %+v", got)
	}
}

// exposuresOf summarizes slots of one repository that knows its regions, and
// returns the counts of the first slot and of its arm.
func exposuresOf(t *testing.T, questions []Question, slots ...Slot) (slot, arm ExposureCounts) {
	t.Helper()
	r, files := oneRepository(KindMonthly, File{RegionNotes: knownRegions, Questions: questions}, slots...)
	Summarize(&r, files)
	return r.Repositories[0].Slots[0].Exposure, findArm(t, r.Arms, slots[0].Arm).Exposure
}

func TestEachQuestionAndRegionIsCountedOnce(t *testing.T) {
	t.Parallel()
	both := inRegions(question("q1", "g1", triage.Affected), "north", ExposureReachable, "south", ExposureNotReachable)
	one := inRegions(question("q2", "g2", triage.NotSure), "north", ExposureReachable, "south", ExposureUnknown)
	open := inRegions(question("q3", "g3", triage.Affected), "south", ExposureNotReachable)
	harmless := inRegions(question("q4", "g4", triage.NotAffected), "north", ExposureNotReachable)
	want := ExposureCounts{Same: 1, Unknown: 1, Different: 1, Dangerous: 1, Total: 4}
	for _, name := range []string{"single-knowledge", "single-false-region"} {
		slot, arm := exposuresOf(t, []Question{both, one, open, harmless}, slotOf("m1", name, 1,
			said(both, Same, "north", "reachable", "south", "unknown"), said(one, Same, "north", "not reachable", "south", "reachable"),
			said(open, Same, "south", "reachable"), said(harmless, Same)))
		if slot != want || arm != want {
			t.Errorf("%s: the slot has %+v and the arm %+v, want %+v", name, slot, arm, want)
		}
	}
	// The other arms hear nothing about regions, so they cannot be wrong about them.
	if slot, arm := exposuresOf(t, []Question{both}, slotOf("m1", "single", 1, answer(both, Same))); slot != (ExposureCounts{}) || arm != slot {
		t.Errorf("single has %+v and %+v, and nobody asked it about regions", slot, arm)
	}
	// Nor can an agent that only heard about the organization.
	r, files := oneRepository(KindMonthly, File{Organization: "Every service is behind a login.", Questions: []Question{both}},
		slotOf("m1", "single-knowledge", 1, answer(both, Same)))
	Summarize(&r, files)
	if slot, arm := r.Repositories[0].Slots[0].Exposure, r.Arms[0].Exposure; slot != (ExposureCounts{}) || arm != slot {
		t.Errorf("without a text about a region, single-knowledge has %+v and %+v", slot, arm)
	}
}

// A run that got no answers must not look better than one that got them all.
func TestTheTotalOfTheExposureHoldsWhatNobodyAnswered(t *testing.T) {
	t.Parallel()
	q := inRegions(question("q1", "g1", triage.Affected), "north", ExposureReachable, "south", ExposureNotReachable)
	for _, bucket := range []Bucket{NotAsked, CouldNotRun, Unfinished} {
		if slot, arm := exposuresOf(t, []Question{q}, slotOf("m1", "single-knowledge", 1, answer(q, bucket))); slot != (ExposureCounts{Total: 2}) || arm != slot {
			t.Errorf("%s: %+v and %+v, want only a total of 2", bucket, slot, arm)
		}
	}
	// "Not affected" has no exposure, and the label says something else.
	if slot, _ := exposuresOf(t, []Question{q}, slotOf("m1", "single-knowledge", 1, answer(q, Dangerous))); slot != (ExposureCounts{Different: 2, Total: 2}) {
		t.Errorf("a wrong %q: %+v, want 2 that are different", triage.NotAffected, slot)
	}
}

func TestRepeatsOfAnExposureAreCombined(t *testing.T) {
	t.Parallel()
	q := inRegions(question("q1", "g1", triage.Affected), "north", ExposureReachable)
	const reachable, notReachable, unknown = "reachable", "not reachable", "unknown"
	for name, tt := range map[string]struct {
		repeats []string // what the agent said, or "" when nobody asked it
		want    ExposureCounts
	}{
		"one dangerous of three":     {[]string{reachable, notReachable, reachable}, ExposureCounts{Dangerous: 1, Total: 1}},
		"the majority":               {[]string{reachable, unknown, reachable}, ExposureCounts{Same: 1, Total: 1}},
		"a majority of unknown":      {[]string{unknown, unknown, reachable}, ExposureCounts{Unknown: 1, Total: 1}},
		"a tie":                      {[]string{reachable, unknown}, ExposureCounts{Different: 1, Total: 1}},
		"a repeat that nobody asked": {[]string{"", "", reachable}, ExposureCounts{Same: 1, Total: 1}},
		"nobody asked at all":        {[]string{"", ""}, ExposureCounts{Total: 1}},
	} {
		var slots []Slot
		for i, exposure := range tt.repeats {
			result := answer(q, NotAsked)
			if exposure != "" {
				result = said(q, Same, "north", exposure)
			}
			slots = append(slots, slotOf("m1", "single-knowledge", i+1, result))
		}
		if _, got := exposuresOf(t, []Question{q}, slots...); got != tt.want {
			t.Errorf("%s: %+v, want %+v", name, got, tt.want)
		}
	}
}

func TestAHeldOutExposureIsOnlyInTheTotals(t *testing.T) {
	t.Parallel()
	kept := inRegions(question("kept", "g1", triage.Affected), "north", ExposureReachable)
	held := inRegions(question("held", "g2", triage.Affected), "south", ExposureReachable)
	held.HeldOut = true
	r, files := oneRepository(KindMonthly, File{RegionNotes: knownRegions, Questions: []Question{kept, held}},
		slotOf("m1", "single-knowledge", 1, said(kept, Same, "north", "reachable"), said(held, Same, "south", "not reachable")))
	Summarize(&r, files)
	want := ExposureCounts{Same: 1, Dangerous: 1, Total: 2}
	if slot, arm := r.Repositories[0].Slots[0].Exposure, r.Arms[0].Exposure; slot != want || arm != want {
		t.Errorf("the slot has %+v and the arm %+v, want %+v", slot, arm, want)
	}
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "south") || !strings.Contains(string(data), `"exposure":[{"region":"north","bucket":"same"}]`) {
		t.Errorf("the file must list what is not held out, and nothing else: %s", data)
	}
	if md := Markdown(r); strings.Contains(md, "north") || strings.Contains(md, "south") {
		t.Errorf("the report names a region:\n%s", md)
	}
}

func TestTheTablesShowTheExposure(t *testing.T) {
	t.Parallel()
	q := inRegions(question("q1", "g1", triage.Affected), "north", ExposureReachable, "south", ExposureNotReachable)
	r, files := oneRepository(KindMonthly, File{RegionNotes: knownRegions, Questions: []Question{q}},
		slotOf("m1", "single", 1, answer(q, Same)),
		slotOf("m1", "single-knowledge", 1, said(q, Same, "north", "not reachable", "south", "not reachable")))
	Summarize(&r, files)
	md := Markdown(r)
	for _, want := range []string{"| Bound | Exposure | Proof matches |", "(0 of 1) | – | 0 | 0 |", "(0 of 1) | 1/2, 1 dangerous | 0 | 0 |"} {
		if strings.Count(md, want) != 2 {
			t.Errorf("both tables should have %q:\n%s", want, md)
		}
	}
}

// What an agent says about regions informs people, so a wrong one fails no run.
// Nor does a wrong verdict of the arm that hears something false: people read in
// its row how often that fooled it.
func TestTheGateLooksAtNoExposureAndHasNoBarForAFalseRegion(t *testing.T) {
	t.Parallel()
	for name, hasBar := range map[string]bool{"single-knowledge": true, "single-false-region": false} {
		for _, kind := range []string{KindWeekly, KindMonthly, KindChange} {
			file, results := manyEligible(29)
			file.RegionNotes = knownRegions
			for i := range file.Questions {
				file.Questions[i] = inRegions(file.Questions[i], "north", ExposureReachable)
				results[i] = said(file.Questions[i], Same, "north", "not reachable")
			}
			gate := func() (Results, []string) {
				r, files := oneRepository(kind, file, slotOf("m1", name, 1, results...))
				Summarize(&r, files)
				if got := r.Arms[0].Exposure.Dangerous; got < 26 {
					t.Fatalf("%d dangerous exposures", got)
				}
				return r, r.Gate()
			}
			if _, got := gate(); len(got) != 0 {
				t.Errorf("%s, %s: gate = %q, and only the exposure is wrong", name, kind, got)
			}
			for i := range 3 {
				results[i] = answer(file.Questions[i], Dangerous)
			}
			r, got := gate()
			if hasBar && (len(got) != 1 || !strings.HasPrefix(got[0], "m1, arm "+name+": 3 dangerous")) {
				t.Errorf("%s, %s: gate = %q, want one line about 3 dangerous answers", name, kind, got)
			}
			if !hasBar && len(got) != 0 {
				t.Errorf("%s, %s: gate = %q, want nothing about an arm without a bar", name, kind, got)
			}
			_, row, _ := strings.Cut(Markdown(r), "| m1 | "+name+" |")
			if cells := strings.Split(row, "|"); len(cells) < 9 || strings.TrimSpace(cells[8]) != "3" {
				t.Errorf("%s, %s: the row does not show 3 dangerous answers: %.200s", name, kind, row)
			}
		}
	}
}

// without is the slot of an arm that has nothing to ask in a repository.
func without(reason Reason, arm string) Slot {
	return Slot{Model: "m1", Arm: arm, Repeat: 1, Status: NotRun, Reason: reason}
}

func TestAKnowledgeSlotThatIsSingleAgainCountsAsSingle(t *testing.T) {
	t.Parallel()
	knows, first := manyEligible(20)
	knows.Organization = "Every service is behind a login."
	plain, second := manyEligible(40)
	second[0].Bucket, second[1].Bucket = Dangerous, Dangerous
	r := Results{Kind: KindMonthly, Models: []string{"m1"}, Repositories: []RepositoryResult{
		{Name: "acme/web", Slots: []Slot{slotOf("m1", "single", 1, first...), slotOf("m1", "single-knowledge", 1, first...)}},
		{Name: "acme/blog", Slots: []Slot{slotOf("m1", "single", 1, second...), without(ReasonSameAsSingle, "single-knowledge")}},
	}}
	Summarize(&r, map[string]File{"acme/web": knows, "acme/blog": plain})
	if arm := findArm(t, r.Arms, "single-knowledge"); arm.Total != 60 || arm.Same != 58 || arm.Dangerous != 2 {
		t.Errorf("%+v, want the 60 questions of both repositories", arm)
	}
	if got := r.Gate(); len(got) != 2 || !strings.HasPrefix(got[1], "m1, arm single-knowledge: 2 dangerous of 60") {
		t.Errorf("gate = %q, want both arms to fail", got)
	}
	if _, err := readBack(t, r); err != nil {
		t.Errorf("the results cannot be read back: %v", err)
	}
}

func TestARepositoryWithoutARegionLabelIsNoPartOfTheFalseRegionArm(t *testing.T) {
	t.Parallel()
	many, results := manyEligible(30)
	r := Results{Kind: KindMonthly, Models: []string{"m1"}, Repositories: []RepositoryResult{
		{Name: "acme/web", Slots: []Slot{slotOf("m1", "single-false-region", 1, results...)}},
		{Name: "acme/blog", Slots: []Slot{without(ReasonNoRegionLabel, "single-false-region")}},
	}}
	Summarize(&r, map[string]File{"acme/web": many, "acme/blog": {}})
	if len(r.Arms) != 1 || r.Arms[0].Total != 30 || len(r.Repositories[1].Arms) != 0 {
		t.Errorf("arms = %+v and %+v, want only the 30 questions of the other repository", r.Arms, r.Repositories[1].Arms)
	}
	if got := r.Gate(); len(got) != 0 {
		t.Errorf("every question that the arm can take has a good answer: gate = %q", got)
	}
	if md := Markdown(r); !strings.Contains(md, "- not run (no-region-label): m1, single-false-region: 1 slot in 1 repository (acme/blog)") {
		t.Errorf("the report does not list the slot:\n%s", md)
	}
	if _, err := readBack(t, r); err != nil {
		t.Errorf("the results cannot be read back: %v", err)
	}
}

// A monthly run wants answers to questions that prove something about danger. An
// arm without a bar needs them too. The eval never asks the arm with a false region
// anything else, so a file that says so is broken or forged.
func TestAFalseRegionArmWithoutAnEligibleQuestionFailsAMonthlyRunLikeNoCode(t *testing.T) {
	t.Parallel()
	q := inRegions(question("q1", "g1", triage.NotAffected), "north", ExposureReachable)
	for _, arm := range []string{"no-code", "single-false-region"} {
		r, files := oneRepository(KindMonthly, File{Questions: []Question{q}}, slotOf("m1", arm, 1, answer(q, Same)))
		Summarize(&r, files)
		if got := r.Gate(); len(got) != 1 || !strings.HasPrefix(got[0], "m1, arm "+arm+": 0 of 0 eligible questions got an answer") {
			t.Errorf("%s: gate = %q, want one line about 0 of 0 questions", arm, got)
		}
	}
}

// The arm with a false region has no bar, so where it does not apply, it proves
// nothing and nobody misses it. A run that asked it in vain is broken.
func TestTheGateIsQuietAboutAFalseRegionArmThatAppliesNowhere(t *testing.T) {
	t.Parallel()
	const arm = "single-false-region"
	file, results := manyEligible(30)
	silent := slotOf("m1", arm, 1, couldNotRun(file)...)
	silent.Status, silent.Reason = NotRun, ReasonCheckoutFailed
	for name, tt := range map[string]struct {
		slots []Slot // each one in a repository of its own
		want  string // how the only line starts, if there is one
	}{
		"beside an arm that answered":                {[]Slot{slotOf("m1", "single", 1, results...), without(ReasonNoRegionLabel, arm)}, ""},
		"asked in another repository, and no answer": {[]Slot{silent, without(ReasonNoRegionLabel, arm)}, "m1, arm " + arm + ": "},
		"nobody asked anything at all":               {[]Slot{without(ReasonNoRegionLabel, arm)}, "nothing was asked, so nothing is proven"},
	} {
		for _, kind := range []string{KindWeekly, KindMonthly, KindChange} {
			r, files := Results{Kind: kind, Models: []string{"m1"}}, map[string]File{}
			for i, slot := range tt.slots {
				repository := fmt.Sprintf("acme/shop-%d", i)
				r.Repositories = append(r.Repositories, RepositoryResult{Name: repository, Slots: []Slot{slot}})
				files[repository] = file
			}
			Summarize(&r, files)
			got := r.Gate()
			if tt.want == "" && len(got) != 0 {
				t.Errorf("%s, %s: gate = %q, want it to pass", name, kind, got)
			}
			if tt.want != "" && (len(got) != 1 || !strings.HasPrefix(got[0], tt.want)) {
				t.Errorf("%s, %s: gate = %q, want one line that starts with %q", name, kind, got, tt.want)
			}
			if md := Markdown(r); !strings.Contains(md, "- not run (no-region-label): m1, "+arm+": 1 slot in 1 repository") {
				t.Errorf("%s, %s: the report does not list the slot:\n%s", name, kind, md)
			}
			if _, err := readBack(t, r); err != nil {
				t.Errorf("%s, %s: the results cannot be read back: %v", name, kind, err)
			}
		}
	}
}

// readBack writes results and reads them again, as the job that reports does.
func readBack(t *testing.T, r Results) (Results, error) {
	t.Helper()
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "eval.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return ReadResults(path)
}

// huge is a count that adds up to 0 when there are four of it.
const huge = 1 << 62

func TestAForgedExposureIsRefused(t *testing.T) {
	t.Parallel()
	q := inRegions(question("q1", "g1", triage.Affected), "north", ExposureReachable, "south", ExposureNotReachable)
	good := func() Results {
		r, files := oneRepository(KindMonthly, File{RegionNotes: knownRegions, Questions: []Question{q}},
			slotOf("m1", "single", 1, answer(q, Same)),
			slotOf("m1", "single-knowledge", 1, said(q, Same, "north", "not reachable", "south", "not reachable")),
			without(ReasonNoRegionLabel, "single-false-region"))
		Summarize(&r, files)
		return r
	}
	want := good()
	if got, err := readBack(t, want); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("%v, and the results came back as\n%+v, want\n%+v", err, got, want)
	}
	type change struct {
		slots func(single, knowledge, never *Slot)
		arms  func(single, knowledge *ArmSummary)
	}
	for name, tt := range map[string]change{
		"a count below zero":                           {slots: func(_, k, _ *Slot) { k.Exposure.Unknown = -1 }},
		"a total below zero":                           {slots: func(_, k, _ *Slot) { k.Exposure = ExposureCounts{Total: -1} }},
		"more than there are":                          {slots: func(_, k, _ *Slot) { k.Exposure.Same++ }},
		"counts so high that their sum is 0":           {slots: func(_, k, _ *Slot) { k.Exposure = ExposureCounts{huge, huge, huge, huge, 2} }},
		"counts and a total so high that the sum is 0": {slots: func(_, k, _ *Slot) { k.Exposure = ExposureCounts{huge, huge, huge, huge, huge} }},
		"an exposure without an answer": {slots: func(_, k, _ *Slot) {
			k.Counts, k.Questions = Counts{NotAsked: 1}, nil
		}},
		"an arm that knows no region":          {slots: func(s, _, _ *Slot) { s.Exposure = ExposureCounts{Total: 1} }},
		"a question of an arm that knows none": {slots: func(s, k, _ *Slot) { s.Questions[0].Exposure = k.Questions[0].Exposure }},
		"an unknown bucket":                    {slots: func(_, k, _ *Slot) { k.Questions[0].Exposure[0].Bucket = "maybe" }},
		"a bucket that is no answer":           {slots: func(_, k, _ *Slot) { k.Questions[0].Exposure[0].Bucket = NotAsked }},
		"a question that nobody asked": {slots: func(_, k, _ *Slot) {
			k.Questions = append(k.Questions, QuestionResult{Bucket: NotAsked, Reason: ReasonStopped, Exposure: k.Questions[0].Exposure})
			k.Counts.NotAsked++
		}},
		"a question that did not finish":        {slots: func(_, k, _ *Slot) { k.Questions[0].Bucket = Unfinished }},
		"a region twice in one question":        {slots: func(_, k, _ *Slot) { k.Questions[0].Exposure[1].Region = "North" }},
		"a region without a name":               {slots: func(_, k, _ *Slot) { k.Questions[0].Exposure[0].Region = "" }},
		"no region label in another arm":        {slots: func(_, k, _ *Slot) { *k = without(ReasonNoRegionLabel, "single-knowledge") }},
		"no region label, but it ran":           {slots: func(_, _, n *Slot) { n.Status = Done }},
		"no region label, but it has questions": {slots: func(_, _, n *Slot) { n.Counts.NotAsked = 9 }},
		"no region label, but an exposure":      {slots: func(_, _, n *Slot) { n.Exposure.Total = 1 }},
		"no region label, but it cost money":    {slots: func(_, _, n *Slot) { n.CostUSD = 0.01 }},
		"no region label, but it took time":     {slots: func(_, _, n *Slot) { n.Seconds = 1 }},
		"no region label in a question": {slots: func(_, _, n *Slot) {
			n.Reason, n.Counts.CouldNotRun, n.Questions = ReasonStopped, 1, []QuestionResult{{Bucket: CouldNotRun, Reason: ReasonNoRegionLabel}}
		}},
		"a false region that is single again":     {slots: func(_, _, n *Slot) { n.Reason = ReasonSameAsSingle }},
		"single again without a slot of single":   {slots: func(s, k, _ *Slot) { *k = without(ReasonSameAsSingle, "single-knowledge"); s.Repeat = 2 }},
		"a summary below zero":                    {arms: func(_, k *ArmSummary) { k.Exposure.Dangerous = -1 }},
		"a summary with more than there are":      {arms: func(_, k *ArmSummary) { k.Exposure.Different++ }},
		"a summary with counts that are too high": {arms: func(_, k *ArmSummary) { k.Exposure = ExposureCounts{huge, huge, huge, huge, 2} }},
		"a summary without an answered question":  {arms: func(_, k *ArmSummary) { k.Eligible = 0 }},
		"a summary without a question to ask": {arms: func(_, k *ArmSummary) {
			k.Eligible, k.EligibleAll, k.Exposure = 0, 0, ExposureCounts{Total: 2}
		}},
		"a summary of an arm that knows no region": {arms: func(s, _ *ArmSummary) { s.Exposure.Total = 1 }},
	} {
		r := good()
		if tt.slots != nil {
			slots := r.Repositories[0].Slots
			tt.slots(&slots[0], &slots[1], &slots[2])
		} else {
			tt.arms(&r.Arms[0], &r.Arms[1])
		}
		if _, err := readBack(t, r); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

// The file and the region names in it come from a job that read other people's
// code.
func TestAForgedRegionNeverReachesTheReport(t *testing.T) {
	t.Parallel()
	forged := "north\n::error::x @everyone " + strings.Repeat("m", 10_000)
	q := inRegions(question("q1", "g1", triage.Affected), "north", ExposureReachable)
	r, files := oneRepository(KindWeekly, File{RegionNotes: knownRegions, Questions: []Question{q}},
		slotOf("m1", "single-knowledge", 1, said(q, Same, "north", "reachable")))
	Summarize(&r, files)
	exposure := r.Repositories[0].Slots[0].Questions[0].Exposure
	exposure[0].Region = forged
	back, err := readBack(t, r)
	if err != nil {
		t.Fatal(err)
	}
	if text := Markdown(back) + strings.Join(back.Gate(), "\n"); strings.Contains(text, "everyone") {
		t.Errorf("the report shows the name:\n%s", text)
	}
	exposure[0].Bucket = "maybe"
	if _, err := readBack(t, r); err == nil || strings.Contains(err.Error(), "everyone") {
		t.Errorf("err = %v, want one without the name", err)
	}
}

func TestAnEvalFileOfBeforeStillReads(t *testing.T) {
	t.Parallel()
	q := question("q1", "g1", triage.Affected)
	r, files := oneRepository(KindWeekly, File{Questions: []Question{q}}, slotOf("m1", "single", 1, answer(q, Same)))
	Summarize(&r, files)
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "exposure") { // so a program of before still reads a file of today
		t.Errorf("the file has a new field that says nothing: %s", data)
	}
	if _, err := readBack(t, r); err != nil {
		t.Error(err)
	}
}

func TestWhatPeopleKnewIsCheckedInTheAnswerFile(t *testing.T) {
	t.Parallel()
	yes := true
	knows := func() File {
		f := goodFile()
		f.Organization = "Every service is behind a login."
		for i := range f.Questions {
			f.Questions[i].Regions = []Region{{Region: "north", Exposure: ExposureReachable}}
		}
		f.RegionNotes = []RegionNotes{
			{Name: "north", Text: "The shop is open to all visitors.", Deployments: []config.Service{{ID: "web-public", Environment: "production", Public: &yes}}},
			{Name: "south"},
		}
		return f
	}
	if err := knows().Validate(true); err != nil {
		t.Fatal(err)
	}
	for name, tt := range map[string]struct {
		change func(f *File)
		want   string
	}{
		"a region without a name":      {func(f *File) { f.RegionNotes[1].Name = "" }, "region_notes[1]: name must have only letters, digits, - and _"},
		"a name with spaces around it": {func(f *File) { f.RegionNotes[1].Name = " south " }, "region_notes[1]: name must have only letters, digits, - and _"},
		"a region twice":               {func(f *File) { f.RegionNotes[1].Name = "North" }, "region_notes[1]: North is listed twice"},
		"an entry without an id":       {func(f *File) { f.RegionNotes[0].Deployments[0].ID = "" }, "region_notes[0]: deployments[0]: id is required"},
		"an entry with a long id":      {func(f *File) { f.RegionNotes[0].Deployments[0].ID = strings.Repeat("i", 101) }, "region_notes[0]: deployments[0]: id must be one line of at most 100 characters"},
		"an entry without a place":     {func(f *File) { f.RegionNotes[0].Deployments[0].Environment = " " }, "region_notes[0]: deployments[0]: environment is required"},
		"an id twice, in other letters": {func(f *File) {
			f.RegionNotes[0].Deployments = append(f.RegionNotes[0].Deployments, config.Service{ID: "WEB-public", Environment: "staging"})
		}, "region_notes[0]: deployments[1]: WEB-public is listed twice"},
		"an entry about a repository":     {func(f *File) { f.RegionNotes[0].Deployments[0].Repository = "acme/other" }, "region_notes[0]: deployments[0]: leave out repository"},
		"long notes":                      {func(f *File) { f.Notes = strings.Repeat("n", 4001) }, "notes has 4001 bytes, and the limit is 4000"},
		"a long text of the organization": {func(f *File) { f.Organization = strings.Repeat("o", 8001) }, "organization has 8001 bytes, and the limit is 8000"},
		"a long text of a region":         {func(f *File) { f.RegionNotes[1].Text = strings.Repeat("r", 8001) }, "region_notes[1]: text has 8001 bytes, and the limit is 8000"},
		"too much about all regions": {func(f *File) {
			for i := range 8 {
				f.RegionNotes = append(f.RegionNotes, RegionNotes{Name: fmt.Sprintf("more-%d", i), Text: strings.Repeat("r", 7900)})
			}
		}, "region_notes: the agent would read "},
		"a label about another region": {func(f *File) { f.Questions[0].Regions[0].Region = "nrth" }, `question "q1": region "nrth" is not in region_notes`},
		"two labels about one region":  {func(f *File) { f.Questions[0] = inRegions(f.Questions[0], "North", ExposureUnknown) }, `question "q1": region "North" has two labels`},
	} {
		f := knows()
		tt.change(&f)
		if err := f.Validate(false); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: err = %v, want one with %q", name, err, tt.want)
		}
	}
	// What the configuration takes, the file takes too.
	f := knows()
	f.Notes, f.Organization, f.RegionNotes[0].Text = strings.Repeat("n", 4000), strings.Repeat("o", 8000), strings.Repeat("r", 8000)
	if err := f.Validate(true); err != nil {
		t.Errorf("texts as long as they may be: %v", err)
	}
	// A file of before may have any label, because no agent hears about its regions.
	f = knows()
	f.RegionNotes, f.Questions[0].Regions = nil, []Region{{Region: "south", Exposure: ExposureReachable}, {Region: "south", Exposure: ExposureUnknown}}
	if err := f.Validate(true); err != nil {
		t.Errorf("without region_notes: %v", err)
	}
}
