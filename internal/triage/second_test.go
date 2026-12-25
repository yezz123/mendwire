package triage

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/httpx"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/traces"
	"github.com/yezz123/mendwire/internal/traces/tracestest"
)

// fakeDoubter is the second agent.
type fakeDoubter struct {
	asked  []SecondQuestion
	budget []float64
	answer func(claim Claim) Answer
	cost   float64
	err    error
	model  string
}

func (f *fakeDoubter) Doubt(_ context.Context, _ string, question SecondQuestion, budget float64) (Reply, error) {
	f.asked, f.budget = append(f.asked, question), append(f.budget, budget)
	reply := Reply{CostUSD: f.cost, Model: f.model}
	if f.err != nil {
		return reply, f.err
	}
	for _, claim := range question.Answers {
		if answer := f.answer(claim); answer.Verdict != "" {
			answer.Vulnerability = claim.Vulnerability
			reply.Answers = append(reply.Answers, answer)
		}
	}
	return reply, nil
}

// These answers pass the checks of Mendwire.
var (
	saysAffected = Answer{Verdict: Affected, Reach: ReachEasy, Reason: "Every visitor reaches the pages of this app.", Proof: []Proof{{File: "app/policy.py", Line: 4, Text: "return request.url.path"}}}
	saysNot      = Answer{Verdict: NotAffected, Reason: "The project never uses StaticFiles.", Proof: []Proof{{Search: "StaticFiles"}}}
	saysNotSure  = Answer{Verdict: NotSure, Reason: "The setting comes from outside the project."}
	saysUnproven = Answer{Verdict: Affected, Reason: "Every visitor reaches the pages of this app.", Proof: []Proof{{File: "gone.py", Line: 1, Text: "app = Gone()"}}}
)

// run asks about one vulnerability. The first agent gives the answers in turn.
func run(t *testing.T, target *Triager, first ...Answer) (Answer, *fakeAsker) {
	t.Helper()
	asker := &fakeAsker{cost: 0.1}
	asker.answer = func(Question, string) Answer { return first[min(len(asker.asked), len(first))-1] }
	target.Asker = asker
	result, err := target.Run(t.Context(), Request{Repository: "acme/web", Dir: checkout(t), Findings: []model.Finding{finding("starlette", "CVE-1")}})
	if err != nil || len(result.Answers) != 1 || len(result.Problems) > 0 {
		t.Fatalf("%+v, %v", result, err)
	}
	if err := result.Answers[0].Validate(); err != nil {
		t.Errorf("the job that publishes would refuse the answer: %v", err)
	}
	return result.Answers[0], asker
}

func TestASecondAgentDoubtsEveryAnswer(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		first  []Answer // what the first agent says, and says again when it is asked again
		second Answer
		want   Verdict
		says   Verdict // what is kept of the second agent
		proven bool    // whether the other side has a proof
		asked  int     // how often the first agent was asked
		before Verdict // what the answer was until the second look
	}{
		"both say affected":     {[]Answer{saysAffected}, saysAffected, Affected, Affected, false, 1, ""},
		"both say not affected": {[]Answer{saysNot}, saysNot, NotAffected, NotAffected, false, 1, ""},
		"both are not sure":     {[]Answer{saysNotSure}, saysNotSure, NotSure, NotSure, false, 1, ""},
		// To agree needs no proof of its own: the answer has one.
		"agrees with a wrong proof": {[]Answer{saysAffected}, saysUnproven, Affected, Affected, false, 1, ""},

		// An objection without a proof changes nothing, but a person sees it.
		"a doubt about affected":        {[]Answer{saysAffected}, saysNotSure, Affected, NotSure, false, 1, ""},
		"a doubt about not affected":    {[]Answer{saysNot}, saysNotSure, NotAffected, NotSure, false, 1, ""},
		"an objection with a bad proof": {[]Answer{saysNot}, saysUnproven, NotAffected, Affected, false, 1, ""},

		// With a proof, somebody looks at both sides again.
		"a false alarm":             {[]Answer{saysAffected, saysNot}, saysNot, NotAffected, NotAffected, true, 2, Affected},
		"a missed use":              {[]Answer{saysNot, saysAffected}, saysAffected, Affected, Affected, true, 2, NotAffected},
		"the missing part is found": {[]Answer{saysNotSure, saysAffected}, saysAffected, Affected, Affected, false, 2, NotSure},
		"a real alarm stays":        {[]Answer{saysAffected, saysAffected}, saysNot, Affected, NotAffected, true, 2, ""},
		"nobody can tell":           {[]Answer{saysAffected, saysNotSure}, saysNot, NotSure, NotAffected, true, 2, Affected},
		"still not sure":            {[]Answer{saysNotSure, saysNotSure}, saysNot, NotSure, NotAffected, true, 2, ""},

		// "not affected" never stands against a proof of the opposite.
		"not affected twice":        {[]Answer{saysNot, saysNot}, saysAffected, NotSure, Affected, true, 2, ""},
		"from not sure to not":      {[]Answer{saysNotSure, saysNot}, saysAffected, NotSure, Affected, true, 2, ""},
		"no proof the second time":  {[]Answer{saysNot, saysUnproven}, saysAffected, NotSure, Affected, true, 2, ""},
		"an alarm without an echo":  {[]Answer{saysAffected, saysUnproven}, saysNot, Affected, NotAffected, true, 2, ""},
		"after a refused answer":    {[]Answer{saysUnproven, saysNot, saysNot}, saysAffected, NotSure, Affected, true, 3, ""},
		"after a refused answer, 2": {[]Answer{saysUnproven, saysNot}, saysNot, NotAffected, NotAffected, false, 2, ""},
	} {
		now := time.Now()
		doubter := &fakeDoubter{cost: 0.1, answer: func(Claim) Answer { return tt.second }}
		target := triager(nil, nil, &now)
		target.Doubter = doubter
		got, asker := run(t, target, tt.first...)
		if got.Verdict != tt.want || got.Second == nil || got.Second.Verdict != tt.says || len(got.Second.Proof) > 0 != tt.proven {
			t.Errorf("%s: %+v, second look %+v", name, got, got.Second)
		}
		if len(asker.asked) != tt.asked || len(doubter.asked) != 1 {
			t.Errorf("%s: asked the first agent %d times and the second %d times", name, len(asker.asked), len(doubter.asked))
		}
		// Whoever reads the answer sees the other side, also when there was one before.
		disagrees, changed := got.Second.Verdict != got.Verdict, got.Second.Before != ""
		if disagrees != got.Doubted() || (disagrees || changed) != (got.Second.Reason != "") || (disagrees || changed) != strings.Contains(got.Said(), got.Second.Reason) && got.Second.Reason != "" {
			t.Errorf("%s: %+v, %q", name, got.Second, got.Said())
		}
		if got.Second.Before != tt.before {
			t.Errorf("%s: it was %q before, want %q", name, got.Second.Before, tt.before)
		}
		if before := map[bool]int{true: 2, false: 1}[strings.HasPrefix(name, "after a refused")]; tt.asked > before {
			if refused := asker.asked[len(asker.asked)-1].Refused; len(refused) != 1 || !strings.Contains(refused[0], tt.second.Reason) || !strings.Contains(refused[0], "one says") {
				t.Errorf("%s: the last question does not show both sides: %q", name, refused)
			}
		}
	}
}

func TestTheSecondAgentSeesTheAnswerAndNotWhatItMayNotJudge(t *testing.T) {
	t.Parallel()
	now := time.Now()
	doubter := &fakeDoubter{answer: func(Claim) Answer { return saysAffected }}
	target := triager(&fakeAsker{answer: func(Question, string) Answer { return saysAffected }}, nil, &now)
	target.Doubter = doubter
	_, err := target.Run(t.Context(), Request{
		Repository: "acme/web", Dir: checkout(t), Findings: []model.Finding{finding("starlette", "CVE-1"), finding("starlette", "CVE-2")},
		Notes: "Only staff can sign in.", Report: "Is this one real?", Regions: []Region{{Name: "north"}},
	})
	if err != nil || len(doubter.asked) != 1 {
		t.Fatal(doubter.asked, err)
	}
	asked := doubter.asked[0]
	if len(asked.Answers) != 2 || asked.Answers[0].Answer != Affected || asked.Answers[0].Reason != saysAffected.Reason || len(asked.Answers[0].Proof) != 1 || len(asked.Vulnerabilities) != 2 ||
		asked.Notes == "" || asked.Report == "" || asked.Package != "starlette" || asked.Repository != "acme/web" {
		t.Errorf("%+v", asked)
	}
	if asked.Regions != nil || asked.Refused != nil { // it answers nothing about them
		t.Errorf("%+v", asked)
	}
}

// Whatever goes wrong with the second look, the answer is there, and says that nobody
// looked twice.
func TestAFailedSecondLookKeepsTheAnswer(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		doubter fakeDoubter
		budget  float64
		cost    float64
		asked   int
	}{
		"it broke down":          {fakeDoubter{err: ErrBroken, cost: 0.1}, 1, 0.2, 1},
		"it did not finish":      {fakeDoubter{err: ErrUnfinished, cost: 0.1}, 1, 0.2, 1},
		"it left the answer out": {fakeDoubter{answer: func(Claim) Answer { return Answer{} }, cost: 0.1}, 1, 0.2, 1},
		"it made up a word":      {fakeDoubter{answer: func(Claim) Answer { return Answer{Verdict: "maybe", Reason: "Who knows what this does."} }, cost: 0.1}, 1, 0.2, 1},
		"no money is left":       {fakeDoubter{}, 0.35, 0.1, 0},
	} {
		now := time.Now()
		memory := &fakeMemory{saved: map[string]Answer{}}
		target := triager(nil, memory, &now)
		target.Doubter, target.Budget = &tt.doubter, NewBudget(tt.budget)
		got, _ := run(t, target, saysNot)
		if got.Verdict != NotAffected || got.Second == nil || got.Second.Verdict != "" || !got.Doubted() || len(tt.doubter.asked) != tt.asked {
			t.Errorf("%s: %+v, second look %+v, asked %d times", name, got, got.Second, len(tt.doubter.asked))
		}
		if len(memory.saved) != 1 { // it is paid for
			t.Errorf("%s: saved %v", name, memory.saved)
		}
		if left := target.Budget.left; left < tt.budget-tt.cost-0.001 || left > tt.budget-tt.cost+0.001 {
			t.Errorf("%s: $%.2f left", name, left)
		}
	}
}

func TestTheLastLookNeedsMoneyToo(t *testing.T) {
	t.Parallel()
	for first, want := range map[Verdict]Verdict{NotAffected: NotSure, Affected: Affected} {
		now := time.Now()
		answers := map[Verdict]Answer{NotAffected: saysNot, Affected: saysAffected}
		objection := answers[map[Verdict]Verdict{NotAffected: Affected, Affected: NotAffected}[first]]
		target := triager(nil, nil, &now)
		target.Doubter = &fakeDoubter{cost: 0.7, answer: func(Claim) Answer { return objection }}
		got, asker := run(t, target, answers[first])
		if got.Verdict != want || got.Second.Verdict != objection.Verdict || len(got.Second.Proof) == 0 || len(asker.asked) != 1 {
			t.Errorf("%s: %+v, second look %+v, asked %d times", first, got, got.Second, len(asker.asked))
		}
	}
}

func TestOnlyASettledAnswerIsSaved(t *testing.T) {
	t.Parallel()
	now := time.Now()
	memory := &fakeMemory{saved: map[string]Answer{}}
	target := triager(nil, memory, &now)
	target.Doubter = &fakeDoubter{answer: func(Claim) Answer {
		if len(memory.saved) > 0 {
			t.Error("an answer was saved before the second look")
		}
		return saysAffected
	}}
	run(t, target, saysNot, saysNot)
	for _, saved := range memory.saved {
		if saved.Verdict != NotSure || saved.Second == nil || saved.Second.Verdict != Affected {
			t.Errorf("saved %+v", saved)
		}
	}
	// The next run takes it over, and pays for neither agent.
	target.Doubter = &fakeDoubter{err: errors.New("nobody should ask")}
	got, asker := run(t, target, saysNot)
	if len(asker.asked) != 0 || got.Second == nil || len(got.Second.Proof) != 1 || got.Second.Reason != saysAffected.Reason {
		t.Errorf("asked %d times: %+v, second look %+v", len(asker.asked), got, got.Second)
	}
}

func TestAModelCannotSayThatSomebodyLookedTwice(t *testing.T) {
	t.Parallel()
	now := time.Now()
	claims := saysNot
	claims.Second = &Second{Verdict: NotAffected}
	if got, _ := run(t, triager(nil, nil, &now), claims); got.Second != nil {
		t.Errorf("without a second agent: %+v", got.Second)
	}
	target := triager(nil, nil, &now)
	target.Doubter = &fakeDoubter{err: ErrBroken}
	if got, _ := run(t, target, claims); got.Second == nil || got.Second.Verdict != "" {
		t.Errorf("with one that failed: %+v", got.Second)
	}
	// The no-code arm of the eval takes answers as given, and nobody could look twice.
	target.Unchecked = true
	doubter := &fakeDoubter{}
	target.Doubter = doubter
	if got, _ := run(t, target, claims); got.Second != nil || len(doubter.asked) > 0 {
		t.Errorf("without checks: %+v, asked %d times", got.Second, len(doubter.asked))
	}
}

func TestTheSecondAgentCannotBringInAnything(t *testing.T) {
	t.Parallel()
	for name, second := range map[string]Second{
		"a word that is no answer": {Verdict: "maybe"},
		"a long text":              {Verdict: Affected, Reason: strings.Repeat("a", maxReason+1)},
		"a key":                    {Verdict: Affected, Reason: "The key is ghp_" + strings.Repeat("a1", 18)},
		"a file outside":           {Verdict: Affected, Proof: []Proof{{File: "../secret", Line: 1, Text: "abc"}}},
		"too many proofs":          {Verdict: Affected, Proof: slices.Repeat([]Proof{{File: "app.py", Line: 1, Text: "abc"}}, maxProof+1)},
	} {
		answer := saysNot
		answer.Second = &second
		if answer.Validate() == nil {
			t.Errorf("%s passes", name)
		}
	}
	// What an agent says in one run is cut to a form that passes.
	now := time.Now()
	target := triager(nil, nil, &now)
	objection := saysAffected
	objection.Reason = "The key ghp_" + strings.Repeat("a1", 18) + " is in there. " + strings.Repeat("It is long. ", 100)
	target.Doubter = &fakeDoubter{answer: func(Claim) Answer { return objection }}
	if got, _ := run(t, target, saysAffected, saysNot); got.Verdict != Affected {
		t.Errorf("%+v", got)
	}
	if got, _ := run(t, target, saysNot); got.Verdict != NotSure || strings.Contains(got.Second.Reason, "a1a1") || len(got.Second.Proof) != 1 {
		t.Errorf("%+v, second look %+v", got, got.Second)
	}
}

// Nobody can leave the second look out for a month: such an answer is asked again soon.
func TestAnAnswerWithoutItsSecondLookEndsSooner(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		fails error
		days  int
		asked int
	}{
		"nobody looked, after 6 days": {errors.New("the provider is down"), 6, 1},
		"nobody looked, after 8 days": {errors.New("the provider is down"), 8, 2},
		"somebody looked":             {nil, 8, 1},
	} {
		now, memory := time.Now(), &fakeMemory{saved: map[string]Answer{}}
		target := triager(nil, memory, &now)
		target.Doubter = &fakeDoubter{answer: func(Claim) Answer { return saysAffected }, err: tt.fails}
		_, asker := run(t, target, saysAffected)
		now = now.Add(time.Duration(tt.days) * 24 * time.Hour)
		target.Asker = asker
		if _, err := target.Run(t.Context(), Request{Repository: "acme/web", Dir: checkout(t), Findings: []model.Finding{finding("starlette", "CVE-1")}}); err != nil || len(asker.asked) != tt.asked {
			t.Errorf("%s: asked %d times, want %d, %v", name, len(asker.asked), tt.asked, err)
		}
	}
}

func TestAPersonReadsWhatTheSecondAgentSays(t *testing.T) {
	t.Parallel()
	for want, second := range map[string]*Second{
		"": nil,
		"A second agent should have looked at this answer, but could not.":                                                                 {},
		"A second agent looked too, and came to the same answer.":                                                                          {Verdict: NotAffected},
		"A second agent proved the first answer wrong, and then both came to this one. The first was \"affected\": A page opens archives.": {Verdict: NotAffected, Before: Affected, Reason: "A page opens archives.", Proof: saysAffected.Proof},
		"A second agent has a doubt, but no proof. It says \"not sure\": The setting is not in the project.":                               {Verdict: NotSure, Reason: "The setting is not in the project."},
		"A second agent does not agree, and has a proof. It says \"affected\": The upload page opens archives.":                            {Verdict: Affected, Reason: "The upload page opens archives.", Proof: saysAffected.Proof},
	} {
		answer := saysNot
		answer.Second = second
		if got := answer.SecondLook(); got != want {
			t.Errorf("%+v: %q, want %q", second, got, want)
		}
		if said := answer.Said(); strings.Contains(said, "second agent") != (answer.Doubted() || second != nil && second.Before != "") || !strings.HasPrefix(said, answer.Reason) {
			t.Errorf("%+v: %q", second, said)
		}
	}
}

func TestAPersonSeesTheSecondLook(t *testing.T) {
	t.Parallel()
	service := tracestest.Start(t)
	sender, err := traces.Open(service.Getenv("acme/web"), httpx.New("test"), "")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	asker := &fakeAsker{answer: func(Question, string) Answer { return saysNot }}
	target := triager(asker, nil, &now)
	target.Doubter = &fakeDoubter{answer: func(Claim) Answer { return saysAffected }}
	if _, err := target.Run(traces.With(t.Context(), sender), Request{Repository: "acme/web", Dir: checkout(t), Findings: []model.Finding{finding("starlette", "CVE-1")}}); err != nil {
		t.Fatal(err)
	}
	if _, err := sender.Close(); err != nil {
		t.Fatal(err)
	}
	if want := "question: starlette\n  Mendwire checks CVE-1\n  Mendwire checks the doubt about CVE-1\n  Mendwire checks CVE-1\n"; service.Tree() != want {
		t.Errorf("the service shows\n%s", service.Tree())
	}
	if came, _ := service.Spans()[0].Values[traces.CameOut].(string); !strings.Contains(came, `"not sure"`) || !strings.Contains(came, `"second_look"`) {
		t.Errorf("%s", came)
	}
}
