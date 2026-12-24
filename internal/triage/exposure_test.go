package triage

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/model"
)

func TestOnlyWhatHoldsCountsAsExposure(t *testing.T) {
	t.Parallel()
	yes, no := true, false
	regions := []Region{
		{Name: "north", Text: "In the north, the shop is closed at night.\n  The shop is  open to all visitors.\nweb-public-and-its-page-for-all.\nThe page web-public is open to all visitors.", Deployments: []Deployment{
			{ID: "private", Environment: "production", Public: &no},
			{ID: "unsure", Environment: "staging"},
			{ID: "Web-Public", Environment: "production", Public: &yes},
			{ID: "web-public-and-its-page-for-all", Environment: "production"},
		}},
		{Name: "south", Text: "Only our own staff can open the shop here.", Deployments: []Deployment{
			{ID: "staff", Environment: "production", Public: &no},
			{ID: "tests", Environment: "staging", Public: &no},
		}},
		{Name: "west", Text: "Only our own staff can open the shop here.", Deployments: []Deployment{
			{ID: "staff", Environment: "production", Public: &no},
			{ID: "tests", Environment: "staging", Public: &yes},
		}},
		{Name: "east", Text: "Only our own staff can open the shop here.", Deployments: []Deployment{
			{ID: "known", Environment: "production", Public: &no},
			{ID: "unknown", Environment: "staging"},
		}},
	}
	unknown := func(name string) Exposure { return Exposure{Region: name, Exposure: ExposureUnknown} }
	const staff = "Only our own staff can open the shop here."
	for name, tt := range map[string]struct {
		said Exposure
		want Exposure // of the same region; all others stay unknown
	}{
		"a public entry":                          {Exposure{"north", Reachable, "Web-Public"}, Exposure{"north", Reachable, "Web-Public"}},
		"spaces and other letters":                {Exposure{" North ", Reachable, " web-PUBLIC\n"}, Exposure{"north", Reachable, "Web-Public"}},
		"a private entry shows no way in":         {Exposure{"north", Reachable, "private"}, unknown("north")},
		"nor does one that nobody knows about":    {Exposure{"north", Reachable, "unsure"}, unknown("north")},
		"a sentence of the region":                {Exposure{"north", Reachable, "the shop is OPEN  to all\nvisitors."}, Exposure{"north", Reachable, "The shop is open to all visitors."}},
		"an ID in a sentence":                     {Exposure{"north", Reachable, "The page web-public is open to all visitors."}, Exposure{"north", Reachable, "The page web-public is open to all visitors."}},
		"an ID with a full stop is no sentence":   {Exposure{"north", Reachable, "web-public-and-its-page-for-all."}, unknown("north")},
		"every entry is private":                  {Exposure{"south", NotReachable, "staff"}, Exposure{"south", NotReachable, "staff"}},
		"in every environment":                    {Exposure{"south", NotReachable, "TESTS"}, Exposure{"south", NotReachable, "tests"}},
		"a sentence that nobody else can open it": {Exposure{"south", NotReachable, staff}, Exposure{"south", NotReachable, staff}},
		"it says unknown":                         {Exposure{"north", ExposureUnknown, "Web-Public"}, unknown("north")},
		"a word that does not exist":              {Exposure{"north", "maybe", "Web-Public"}, unknown("north")},
		"no word":                                 {Exposure{"north", "", "Web-Public"}, unknown("north")},
		"no because":                              {Exposure{"north", Reachable, ""}, unknown("north")},
		"a because that is nowhere":               {Exposure{"north", Reachable, "Everybody knows that it is public."}, unknown("north")},
		"an entry of another region":              {Exposure{"south", Reachable, "Web-Public"}, unknown("south")},
		"a sentence of another region":            {Exposure{"south", Reachable, "The shop is open to all visitors."}, unknown("south")},
		"another entry is public":                 {Exposure{"north", NotReachable, "private"}, unknown("north")},
		"the entry itself is public":              {Exposure{"north", NotReachable, "Web-Public"}, unknown("north")},
		"attackers also find a staging system":    {Exposure{"west", NotReachable, "staff"}, unknown("west")},
		"no sentence hides a public entry":        {Exposure{"west", NotReachable, staff}, unknown("west")},
		"nobody knows about another entry":        {Exposure{"east", NotReachable, "known"}, unknown("east")},
		"nobody knows about the entry":            {Exposure{"east", NotReachable, "unknown"}, unknown("east")},
		"then a sentence can tell":                {Exposure{"east", NotReachable, staff}, Exposure{"east", NotReachable, staff}},
	} {
		want := Exposures{unknown("north"), unknown("south"), unknown("west"), unknown("east")}
		for i := range want {
			if want[i].Region == tt.want.Region {
				want[i] = tt.want
			}
		}
		for _, verdict := range []Verdict{Affected, NotSure} {
			answer := Answer{Verdict: verdict, Exposure: Exposures{tt.said}}
			answer.Exposure = answer.CheckedExposure(regions)
			if !reflect.DeepEqual(answer.Exposure, want) {
				t.Errorf("%s: %+v, want %+v", name, answer.Exposure, want)
			}
			if answer.Exposure = answer.CheckedExposure(regions); !reflect.DeepEqual(answer.Exposure, want) {
				t.Errorf("%s: a second check makes it %+v", name, answer.Exposure)
			}
		}
	}

	all := Exposures{{"mars", Reachable, "Web-Public"}, {"north", "maybe", "Web-Public"}, {"NORTH", Reachable, "Web-Public"}, {"south", NotReachable, "staff"}, {"south", Reachable, staff}}
	answer := Answer{Verdict: Affected, Exposure: all}
	answer.Exposure = answer.CheckedExposure(regions)
	if want := (Exposures{unknown("north"), {"south", NotReachable, "staff"}, unknown("west"), unknown("east")}); !reflect.DeepEqual(answer.Exposure, want) {
		t.Errorf("unknown, missing and double regions: %+v, want %+v", answer.Exposure, want)
	}
	for name, answer := range map[string]Answer{"not affected": {Verdict: NotAffected, Exposure: all}, "without regions": {Verdict: Affected, Exposure: all}} {
		checked := regions
		if answer.Verdict == Affected {
			checked = nil
		}
		if answer.Exposure = answer.CheckedExposure(checked); answer.Exposure != nil {
			t.Errorf("%s: %+v, want none", name, answer.Exposure)
		}
	}
}

// A part of a sentence can say the opposite of the whole.
func TestOnlyWholeSentencesCount(t *testing.T) {
	t.Parallel()
	const text = `# The shop in the north

Not only our own staff can open the shop here. It has the address 10.0.0.1. Closed to some,
e.g. partners from the other towns. "Everybody has a key!" The mayor said so. Is it open to every visitor?

- The door is open to all.
* The window is open to all
1. The cellar is open to all.
> Our partners wrote this down.
Twenty letters is ok
Nineteen letters no
`
	for because, want := range map[string]string{
		"Not only our own staff can open the shop here.":       "Not only our own staff can open the shop here.",
		"not only our own staff can open the shop here":        "Not only our own staff can open the shop here.",
		"only our own staff can open the shop here.":           "",
		"only our own staff can open the shop":                 "",
		"Not only our own staff can open the shop":             "",
		"Not only our own staff can open":                      "",
		"It has the address 10.0.0.1.":                         "It has the address 10.0.0.1.",
		"It has the address 10.":                               "",
		"e.g. partners from the other towns.":                  "e.g. partners from the other towns.",
		"partners from the other towns.":                       "",
		`"Everybody has a key!" The mayor said so.`:            `"Everybody has a key!" The mayor said so.`,
		`"Everybody has a key!"`:                               `"Everybody has a key!"`,
		"Is it open to every visitor?":                         "Is it open to every visitor?",
		"Is it open to every visitor":                          "", // without its mark, a question becomes a claim
		"The shop in the north":                                "The shop in the north",
		"The door is open to all.":                             "The door is open to all.",
		"- The door is open to all.":                           "- The door is open to all.",
		"The window is open to all":                            "The window is open to all",
		"The window is open to all.":                           "The window is open to all",
		"The cellar is open to all.":                           "The cellar is open to all.",
		"Our partners wrote this down.":                        "Our partners wrote this down.",
		"The door is open to all. * The window is open to all": "The door is open to all. * The window is open to all",
		"The door is open to all…":                             "",
		"Twenty letters is ok":                                 "Twenty letters is ok",
		"Nineteen letters no":                                  "",
		"Nineteen   letters   no":                              "",
	} {
		region := Region{Name: "north", Text: text}
		answer := Answer{Verdict: Affected, Exposure: Exposures{{"north", Reachable, because}}}
		wanted := Exposures{{"north", ExposureUnknown, ""}}
		if want != "" {
			wanted = Exposures{{"north", Reachable, want}}
		}
		if got := answer.CheckedExposure([]Region{region}); !reflect.DeepEqual(got, wanted) {
			t.Errorf("%q: %+v, want %+v", because, got, wanted)
		}
	}
}

// An issue has little room. The mark shows that a text goes on, and the text has
// to pass the next check with it.
func TestALongSentenceIsCutWithAMark(t *testing.T) {
	t.Parallel()
	check := func(text, because string) Exposure {
		return Answer{Verdict: Affected, Exposure: Exposures{{"north", Reachable, because}}}.CheckedExposure([]Region{{Name: "north", Text: text}})[0]
	}
	long := "Ünser shop is open to " + strings.Repeat("a", maxBecause)
	atSpace := strings.Repeat("a", maxBecause-2) + " and so on, for all visitors."
	for name, text := range map[string]string{
		"one word": long, "a space at the cut": atSpace, "many sentences": strings.Repeat("The shop is open to all. ", 20),
		"it is not the first one": "It is big. " + strings.ToUpper(long),
	} {
		because := strings.TrimPrefix(text, "It is big. ")
		cut := check(text, because)
		if letters := []rune(cut.Because); cut.Exposure != Reachable || len(letters) != maxBecause || string(letters[:maxBecause-1])+"…" != cut.Because || !strings.HasPrefix(because, string(letters[:maxBecause-1])) {
			t.Errorf("%s: it became %+v", name, cut)
		}
		if again := check(text, cut.Because); again != cut {
			t.Errorf("%s: the second check makes it %+v", name, again)
		}
	}
	names := []Region{{Name: "north", Text: strings.Repeat("a", 100) + " " + strings.Repeat("b", 100) + " are open to all visitors.", Deployments: []Deployment{
		{ID: strings.Repeat("a", 100)}, {ID: strings.Repeat("b", 100)},
	}}}
	first := Answer{Verdict: Affected, Exposure: Exposures{{"north", Reachable, names[0].Text}}}.CheckedExposure(names)
	if second := (Answer{Verdict: Affected, Exposure: first}).CheckedExposure(names); !reflect.DeepEqual(first, second) {
		t.Errorf("long names became %+v and then %+v", first, second)
	}
	exact := strings.Repeat("a", maxBecause)
	if got := check(exact, exact); got.Because != exact {
		t.Errorf("a text that has just enough room became %+v", got)
	}
	for name, because := range map[string]string{
		"a part of it":                     long[1:maxBecause] + "…",
		"a shorter part":                   long[:100] + "…",
		"a text without anything after it": exact[1:] + "…",
	} {
		if got := check(long+"\n"+exact, because); got.Exposure != ExposureUnknown {
			t.Errorf("%s counts: %+v", name, got)
		}
	}
}

// A model, or somebody who changed a file, can write anything there. It costs
// only the exposure, never the answer.
func TestABrokenExposureNeverCostsTheAnswer(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]Exposures{
		`[{"region":"north","exposure":"reachable","because":"public"}]`: {{"north", Reachable, "public"}},
		`"reachable"`:           nil,
		`{"north":"reachable"}`: nil,
		`null`:                  nil,
		`7`:                     nil,
		`[7, "north", {"region":["north"]}, {"region":"south","exposure":"unknown","because":null}]`: {{"south", ExposureUnknown, ""}},
	} {
		var answer Answer
		if err := json.Unmarshal([]byte(`{"exposure":`+text+`,"answer":"affected","reason":"It is used."}`), &answer); err != nil {
			t.Errorf("%s: %v", text, err)
		}
		if answer.Verdict != Affected || answer.Reason != "It is used." || !reflect.DeepEqual(answer.Exposure, want) {
			t.Errorf("%s: %+v, want the exposure %+v", text, answer, want)
		}
	}
	if data, err := json.Marshal(Answer{Verdict: Affected}); err != nil || strings.Contains(string(data), "exposure") {
		t.Errorf("an answer without it is %s, %v", data, err)
	}
}

func TestExposureChangesNothingElse(t *testing.T) {
	t.Parallel()
	no := false
	regions := []Region{{Name: "north", Text: "The shop is open to all visitors.", Deployments: []Deployment{{ID: "shop", Environment: "production", Public: &no}}}}
	run := func(regions []Region, said Exposures) (Answer, int) {
		t.Helper()
		now := time.Date(2026, 12, 25, 9, 0, 0, 0, time.UTC)
		asker := &fakeAsker{answer: func(Question, string) Answer {
			return Answer{Verdict: Affected, Reach: ReachEasy, Reason: reason, Proof: []Proof{{File: "app/policy.py", Line: 4, Text: "return request.url.path"}}, Exposure: said}
		}}
		result, err := triager(asker, nil, &now).Run(t.Context(), Request{
			Repository: "acme/web", Dir: checkout(t), Findings: []model.Finding{finding("starlette", "CVE-1")}, Regions: regions,
		})
		if err != nil || len(result.Answers) != 1 {
			t.Fatalf("%+v, %v", result, err)
		}
		return result.Answers[0], len(asker.asked)
	}
	plain, _ := run(nil, nil)
	for name, tt := range map[string]struct {
		said Exposures
		want Exposure
	}{
		"it cannot be reached": {Exposures{{"north", NotReachable, "shop"}}, Exposure{"north", NotReachable, "shop"}},
		"a wrong one":          {Exposures{{"north", "certainly", "nothing"}}, Exposure{"north", ExposureUnknown, ""}},
		"none":                 {nil, Exposure{"north", ExposureUnknown, ""}},
	} {
		got, asked := run(regions, tt.said)
		if asked != 1 || !reflect.DeepEqual(got.Exposure, Exposures{tt.want}) {
			t.Errorf("%s: %d questions, %+v", name, asked, got.Exposure)
		}
		if a, b := Decide(finding("starlette", "CVE-1"), &got), Decide(finding("starlette", "CVE-1"), &plain); a != b {
			t.Errorf("%s: the decision is %+v, and without it %+v", name, a, b)
		}
		got.Exposure, got.Basis, plain.Basis = nil, "", ""
		if !reflect.DeepEqual(got, plain) {
			t.Errorf("%s: %+v, want %+v", name, got, plain)
		}
	}
	if got, _ := run(nil, Exposures{{"north", Reachable, "shop"}}); got.Exposure != nil {
		t.Errorf("nobody asked about regions, but the answer has %+v", got.Exposure)
	}
}

// The text of a region says who can reach a service. It says nothing about the
// code, so it proves no answer.
func TestATextAboutARegionIsNoProof(t *testing.T) {
	t.Parallel()
	now := time.Now()
	asker := &fakeAsker{answer: func(Question, string) Answer {
		return Answer{Verdict: NotAffected, Reason: reason, Proof: []Proof{{Text: "Only our own staff can open the shop here.", File: "south"}}}
	}}
	result, err := triager(asker, nil, &now).Run(t.Context(), Request{
		Repository: "acme/web", Dir: checkout(t), Findings: []model.Finding{finding("starlette", "CVE-1")},
		Regions: []Region{{Name: "south", Text: "Only our own staff can open the shop here."}},
	})
	if err != nil || len(result.Answers) != 1 || result.Answers[0].Verdict != NotSure || len(asker.asked) != 2 {
		t.Fatalf("%d questions, %+v, %v", len(asker.asked), result, err)
	}
	if want := (Exposures{{"south", ExposureUnknown, ""}}); !reflect.DeepEqual(result.Answers[0].Exposure, want) {
		t.Errorf("exposure = %+v, want %+v", result.Answers[0].Exposure, want)
	}
}

// Somebody could change the file with the saved answers.
func TestASavedExposureIsCheckedAgain(t *testing.T) {
	t.Parallel()
	now, dir := time.Now(), checkout(t)
	request := Request{
		Repository: "acme/web", Dir: dir, Findings: []model.Finding{finding("starlette", "CVE-1")},
		Regions: []Region{{Name: "north", Text: "The shop is open to all visitors."}},
	}
	asker := &fakeAsker{answer: func(Question, string) Answer {
		return Answer{Verdict: NotSure, Reason: reason, Exposure: Exposures{{"north", Reachable, "The shop is open to all visitors."}}}
	}}
	memory := &fakeMemory{saved: map[string]Answer{}}
	run := func() Exposures {
		t.Helper()
		result, err := triager(asker, memory, &now).Run(t.Context(), request)
		if err != nil || len(result.Answers) != 1 || len(asker.asked) != 1 {
			t.Fatalf("%d questions, %+v, %v", len(asker.asked), result, err)
		}
		return result.Answers[0].Exposure
	}
	honest := run()
	if again := run(); honest[0].Exposure != Reachable || !reflect.DeepEqual(again, honest) {
		t.Errorf("exposure = %+v, and from the memory %+v", honest, again)
	}
	for key, saved := range memory.saved {
		saved.Exposure = Exposures{{"north", NotReachable, "<b>nobody</b> can reach the shop"}, {"moon", Reachable, "x"}}
		memory.saved[key] = saved
	}
	if got, want := run(), (Exposures{{"north", ExposureUnknown, ""}}); !reflect.DeepEqual(got, want) {
		t.Errorf("a forged one became %+v, want %+v", got, want)
	}
}

// The eval's arm without code takes answers as given, but the names of the
// regions still have to be real.
func TestAnUncheckedAnswerHasAnExposureThatHolds(t *testing.T) {
	t.Parallel()
	now := time.Now()
	target := triager(&fakeAsker{answer: func(Question, string) Answer {
		return Answer{Verdict: Affected, Reason: reason, Exposure: Exposures{{"moon", Reachable, "x"}}}
	}}, nil, &now)
	target.Unchecked = true
	result, err := target.Run(t.Context(), Request{Repository: "acme/web", Dir: checkout(t), Findings: []model.Finding{finding("starlette", "CVE-1")}})
	if err != nil || len(result.Answers) != 1 || result.Answers[0].Exposure != nil {
		t.Errorf("%+v, %v", result, err)
	}
}
