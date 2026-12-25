package spend

import (
	"math"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/yezz123/mendwire/internal/llm"
	"github.com/yezz123/mendwire/skills"
)

func near(a, b float64) bool { return math.Abs(a-b) < 1e-9 }

func TestAPurseKeepsAPartForUrgentJobs(t *testing.T) {
	t.Parallel()
	purse := NewPurse(Allowance{ID: "abcdefghij", USD: 3, Usual: 1})
	if got := purse.Take(2, 1, false); !near(got, 1) {
		t.Errorf("a usual job got %v, want 1", got)
	}
	if got := purse.Take(2, 0.3, false); got != 0 {
		t.Errorf("a second one got %v, want nothing", got)
	}
	if purse.Has(0.3, false) || !purse.Has(2, true) || purse.Has(2.5, true) {
		t.Error("the purse is wrong about what it has")
	}
	if got := purse.Take(5, 0.3, true); !near(got, 2) {
		t.Errorf("an urgent job got %v, want the last 2", got)
	}
	purse.Return(0.5) // of the urgent one
	if got := purse.Take(1, 0.3, false); got != 0 {
		t.Errorf("a usual job got %v of what an urgent one left", got)
	}
	if got := purse.Take(1, 0.3, true); !near(got, 0.5) {
		t.Errorf("an urgent job got %v, want 0.5", got)
	}
}

func TestAJobCanCostMoreThanItReserved(t *testing.T) {
	t.Parallel()
	purse := NewPurse(Allowance{USD: 2, Usual: 2})
	if got := purse.Take(1, 1, false); got != 1 {
		t.Fatalf("took %v", got)
	}
	purse.Return(-0.8) // it cost 1.80
	if got := purse.Take(1, 0.1, false); !near(got, 0.2) {
		t.Errorf("the next one got %v, want 0.2", got)
	}
}

func TestWithoutALimitAPurseOnlyWritesDown(t *testing.T) {
	t.Parallel()
	for name, purse := range map[string]*Purse{"no purse": nil, "no limit": NewPurse(Allowance{Unlimited: true})} {
		if got := purse.Take(7, 1, false); got != 7 {
			t.Errorf("%s: took %v, want 7", name, got)
		}
		purse.Return(1)
		purse.Refuse()
		purse.Add(Job{Kind: skills.Triage, Model: "acme/new", Unknown: true})
		if !purse.Has(1000, false) || purse.Limited() || purse.Notes(10) != nil {
			t.Errorf("%s: it has a limit", name)
		}
		if name == "no limit" && len(purse.Jobs()) != 1 {
			t.Errorf("%s: the job is not written down", name)
		}
	}
}

// Jobs run at the same time, and together they must not get more than there is.
func TestJobsAtTheSameTimeDoNotSpendTheSameMoney(t *testing.T) {
	t.Parallel()
	purse := NewPurse(Allowance{USD: 10, Usual: 8})
	var mu sync.Mutex
	var group sync.WaitGroup
	usual, all := 0.0, 0.0
	for i := range 100 {
		group.Go(func() {
			urgent := i%2 == 0
			got := purse.Take(0.5, 0.5, urgent)
			mu.Lock()
			defer mu.Unlock()
			all += got
			if !urgent {
				usual += got
			}
		})
	}
	group.Wait()
	if all > 10 || usual > 8 || all < 8 {
		t.Errorf("jobs got %v, and usual ones %v", all, usual)
	}
}

func TestAModelWithoutAPriceStopsALimitedPurse(t *testing.T) {
	t.Parallel()
	purse := NewPurse(Allowance{USD: 5, Usual: 5})
	purse.Add(Job{Kind: skills.Triage, Model: "acme/new", Unknown: true, Tokens: llm.Usage{Input: 10, Output: 5}})
	if purse.Has(1, true) || purse.Take(1, 0.3, true) != 0 {
		t.Error("another job could start")
	}
	purse.Refuse()
	notes := purse.Notes(50)
	if len(notes) != 1 || !strings.Contains(notes[0], "nobody knows what acme/new costs") {
		t.Errorf("notes = %q", notes)
	}
	if tokens, unknown := purse.Used(); !unknown || tokens != (llm.Usage{Input: 10, Output: 5}) {
		t.Errorf("used = %+v, %v", tokens, unknown)
	}
}

func TestNotesSayWhyJobsDidNotStart(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		allowance Allowance
		spent     float64
		want      []string
	}{
		"nothing was set aside":     {Allowance{Missing: true}, 0, []string{"1 job for the agent did not start, because nobody has set aside"}},
		"the month is over its sum": {Allowance{Spent: 50}, 0, []string{"**$50.00 of the $50.00 for AI this month**", "because the money for AI of this month is used up"}},
		"only urgent ones are left": {Allowance{USD: 5, Spent: 42}, 0, []string{"**$42.00 of the $50.00", "is kept for urgent vulnerabilities"}},
		"a job that runs again":     {Allowance{ID: "abcdefghij", USD: 5, Usual: 5, Try: 1}.In(2), 0, []string{"an earlier try had its part"}},
		"the run used its part":     {Allowance{USD: 5, Usual: 5, Spent: 10}, 5, []string{"because this run has used up its part"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			purse := NewPurse(test.allowance)
			if test.spent > 0 && purse.Take(test.spent, test.spent, false) == 0 {
				t.Fatal("the first job did not start")
			}
			purse.Refuse()
			notes := purse.Notes(50)
			if len(notes) != len(test.want) {
				t.Fatalf("notes = %q", notes)
			}
			for i, want := range test.want {
				if !strings.Contains(notes[i], want) {
					t.Errorf("%q has no %q", notes[i], want)
				}
			}
		})
	}
	if notes := NewPurse(Allowance{USD: 5, Usual: 5, Spent: 1}).Notes(50); len(notes) != 0 {
		t.Errorf("notes = %q, with nothing to say", notes)
	}
}

func TestHowMuchACommandMaySpend(t *testing.T) {
	t.Parallel()
	run := Need{Most: 30, One: 2}
	for name, test := range map[string]struct {
		need       Need
		spent      float64
		usd, usual float64
	}{
		"the start of the month":             {run, 0, 30, 30},
		"half of the rest at most":           {run, 60, 20, 20},
		"nearly the part for urgent ones":    {run, 78, 11, 2},
		"only urgent ones":                   {run, 85, 7.5, 0},
		"enough for one job":                 {run, 97, 2, 0},
		"less than one job":                  {run, 99, 1, 0},
		"nothing left":                       {run, 100, 0, 0},
		"more than the limit":                {run, 120, 0, 0},
		"a person waits for the answer":      {Need{Most: 2, One: 1, Person: true}, 90, 2, 2},
		"an eval that fits":                  {Need{Most: 5, One: 5, Whole: true}, 70, 5, 5},
		"an eval that does not fit any more": {Need{Most: 5, One: 5, Whole: true}, 76, 0, 0},
	} {
		if usd, usual := test.need.Of(100, test.spent); !near(usd, test.usd) || !near(usual, test.usual) {
			t.Errorf("%s: got %v and %v, want %v and %v", name, usd, usual, test.usd, test.usual)
		}
	}
}

// Runs that start one after the other, before any of them has reported, share
// what is left and never go over it.
func TestManyCommandsNeverReserveMoreThanTheLimit(t *testing.T) {
	t.Parallel()
	spent := 0.0
	for range 1000 {
		usd, _ := Need{Most: 30, One: 2}.Of(50, spent)
		spent += usd
	}
	if spent > 50 {
		t.Errorf("they reserved %v of 50", spent)
	}
}

func TestAnAllowanceSurvivesTheWayBetweenTwoJobs(t *testing.T) {
	t.Parallel()
	for _, want := range []Allowance{
		{Unlimited: true},
		{Missing: true},
		{Spent: 50},
		{ID: "abcdefghij", USD: 12.5, Usual: 2.25, Spent: 27.0001, Try: 3},
	} {
		if got, err := ParseAllowance(want.String()); err != nil || got != want {
			t.Errorf("%s: got %+v, %v", want, got, err)
		}
	}
	for range 100 {
		if id := NewID(); !ValidID(id) {
			t.Fatalf("%q is no ID", id)
		}
	}
}

func FuzzParseAllowance(f *testing.F) {
	for _, text := range []string{
		"", "unlimited", "missing", "none:0:0:50:0", "abcdefghij:2:1:3:1", "abcdefghij:1:2:3:1", "abcdefghij:NaN:1:3:1", "abcdefghij:1:1:Inf:1",
		"abcdefghij:-1:-1:3:1", "abcdefghij:1e300:1:3:1", "$(id):1:1:3:1", "abcdefghij:1:1", "abcdefghij:1:1:1:1:1", "abcdefghij:0x1p4:1:3:-1",
	} {
		f.Add(text)
	}
	f.Fuzz(func(t *testing.T, text string) {
		got, err := ParseAllowance(text)
		if err != nil {
			if got != (Allowance{}) {
				t.Errorf("%q: %+v with an error", text, got)
			}
			return
		}
		if !Amount(got.USD) || !Amount(got.Usual) || got.Usual > got.USD || !(got.Spent >= 0) || got.ID != "" && !ValidID(got.ID) || got.ID == "" && got.USD > 0 {
			t.Errorf("%q was read as %+v", text, got)
		}
	})
}

func TestJobsFromAnotherProcessAreChecked(t *testing.T) {
	t.Parallel()
	good := Job{Repository: "acme/web", Kind: skills.Triage, Subject: "left-pad", Model: "llmgateway/small", USD: 0.2, Tokens: llm.Usage{Input: 10, Cached: 4, Output: 2}}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, spoil := range map[string]func(*Job){
		"an invented kind":            func(j *Job) { j.Kind = "mining" },
		"no model":                    func(j *Job) { j.Model = "" },
		"a model with a line break":   func(j *Job) { j.Model = "a\nb" },
		"an endless subject":          func(j *Job) { j.Subject = strings.Repeat("a", 301) },
		"a cost below zero":           func(j *Job) { j.USD = -1 },
		"a cost that is no number":    func(j *Job) { j.USD = math.NaN() },
		"an endless cost":             func(j *Job) { j.USD = math.Inf(1) },
		"tokens below zero":           func(j *Job) { j.Tokens.Output = -1 },
		"more known tokens than read": func(j *Job) { j.Tokens.Cached = 11 },
		"endless tokens":              func(j *Job) { j.Tokens.Input = 1 << 41 },
	} {
		job := good
		spoil(&job)
		if job.Validate() == nil {
			t.Errorf("%s: it is accepted", name)
		}
	}
}

// The results of a whole run are refused when one job in them is wrong, so a
// strange name of a package must not get that far.
func TestWhatAPurseWritesDownIsAlwaysAccepted(t *testing.T) {
	t.Parallel()
	purse := NewPurse(Allowance{Unlimited: true})
	for _, job := range []Job{
		{},
		{Subject: strings.Repeat("ü", 400), Model: strings.Repeat("m", 301), Repository: "a\x00b\nc"},
		{Subject: "a\xffb", USD: math.NaN(), Tokens: llm.Usage{Input: 5, Cached: 9, Output: -3}},
		{USD: math.Inf(1), Tokens: llm.Usage{Input: 1 << 62, Cached: 1 << 61, Output: 1 << 62}},
		{USD: -4},
	} {
		job.Kind = skills.Triage
		purse.Add(job)
	}
	for _, job := range purse.Jobs() {
		if err := job.Validate(); err != nil {
			t.Errorf("%+v: %v", job, err)
		}
	}
}

// The results of a run are refused when they have a job of an unknown kind.
func TestEveryKindHasAName(t *testing.T) {
	t.Parallel()
	folders, err := filepath.Glob("../../skills/*/SKILL.md")
	if err != nil || len(folders) == 0 {
		t.Fatalf("no skills: %v", err)
	}
	kinds := []string{Eval}
	for _, file := range folders {
		kinds = append(kinds, filepath.Base(filepath.Dir(file)))
	}
	for _, kind := range kinds {
		if KindName(kind) == kind {
			t.Errorf("%s has no name", kind)
		}
	}
	if got := slices.DeleteFunc(kinds, func(kind string) bool { return !Reads(kind) }); len(got) != 4 {
		t.Errorf("these only answer: %q", got)
	}
}
