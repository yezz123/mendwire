package triage

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/gittest"
	"github.com/yezz123/mendwire/internal/httpx"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/traces"
	"github.com/yezz123/mendwire/internal/traces/tracestest"
)

// fakeCodeDoubter is the second agent, which says the same about every place.
type fakeCodeDoubter struct {
	asked []SecondCodeQuestion
	says  Judgement
	cost  float64
	err   error
}

func (f *fakeCodeDoubter) DoubtCode(_ context.Context, _ string, question SecondCodeQuestion, _ float64) (CodeReply, error) {
	f.asked = append(f.asked, question)
	reply := CodeReply{Judgements: map[int]Judgement{}, CostUSD: f.cost}
	for _, claim := range question.Answers {
		if f.says.Verdict != "" {
			reply.Judgements[claim.Place] = f.says
		}
	}
	return reply, f.err
}

// inTurn is the first agent. It gives its answers about a place one after the other.
type inTurn struct {
	asked   []CodeQuestion
	answers []Judgement
}

func (f *inTurn) AskAboutCode(_ context.Context, _ string, question CodeQuestion, _ float64) (CodeReply, error) {
	f.asked = append(f.asked, question)
	reply := CodeReply{Judgements: map[int]Judgement{}, CostUSD: 0.1}
	for _, place := range question.Places {
		reply.Judgements[place.Number] = f.answers[min(len(f.asked), len(f.answers))-1]
	}
	return reply, nil
}

// These answers about line 10 of the shop pass the checks of Mendwire.
var (
	codeIsHarmless = proves(Harmless, 8, "if column not in SORTABLE:")
	codeIsReal     = Judgement{Verdict: Real, Reason: "The export calls this without the check.", Proof: []Proof{{File: "export.py", Line: 1, Text: `ordered(cursor, request.args["column"])`}}}
	codeIsUnclear  = Judgement{Verdict: Unclear, Reason: "The list of columns comes from a setting."}
	codeIsUnproven = Judgement{Verdict: Real, Reason: "The export calls this without the check.", Proof: []Proof{{File: "export.py", Line: 1, Text: "no such line"}}}
)

func shopWithExport(t *testing.T) CodeRequest {
	t.Helper()
	dir := t.TempDir()
	gittest.Write(t, dir, "shop.py", shop)
	gittest.Write(t, dir, "export.py", "ordered(cursor, request.args[\"column\"])\n")
	return CodeRequest{Repository: "acme/shop", Dir: dir, Found: []model.Weakness{inShop("b", 10, model.SeverityHigh)}}
}

func TestASecondAgentDoubtsThatCodeIsHarmless(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		first  []Judgement // what the first agent says, and says again when it is asked again
		second Judgement
		want   CodeVerdict
		says   CodeVerdict // what is kept of the second agent
		proven bool        // whether the other side has a proof
		asked  int         // how often the first agent was asked
		doubts int         // how often the second one was
		before CodeVerdict // what the answer was until the second look
	}{
		"both say harmless":             {[]Judgement{codeIsHarmless}, codeIsHarmless, Harmless, Harmless, false, 1, 1, ""},
		"agrees with a wrong proof":     {[]Judgement{codeIsHarmless}, proves(Harmless, 1, "no such line"), Harmless, Harmless, false, 1, 1, ""},
		"a doubt":                       {[]Judgement{codeIsHarmless}, codeIsUnclear, Harmless, Unclear, false, 1, 1, ""},
		"an objection with a bad proof": {[]Judgement{codeIsHarmless}, codeIsUnproven, Harmless, Real, false, 1, 1, ""},

		"a missed way":            {[]Judgement{codeIsHarmless, codeIsReal}, codeIsReal, Real, Real, true, 2, 1, Harmless},
		"nobody can tell":         {[]Judgement{codeIsHarmless, codeIsUnclear}, codeIsReal, Unclear, Real, true, 2, 1, Harmless},
		"harmless twice":          {[]Judgement{codeIsHarmless, codeIsHarmless}, codeIsReal, Unclear, Real, true, 2, 1, ""},
		"no proof the last time":  {[]Judgement{codeIsHarmless, codeIsUnproven}, codeIsReal, Unclear, Real, true, 2, 1, ""},
		"after a refused answer":  {[]Judgement{codeIsUnproven, codeIsHarmless}, codeIsReal, Unclear, Real, true, 3, 1, ""},
		"nobody doubts real":      {[]Judgement{codeIsReal}, codeIsHarmless, Real, "", false, 1, 0, ""},
		"nobody doubts not sure":  {[]Judgement{codeIsUnclear}, codeIsHarmless, Unclear, "", false, 1, 0, ""},
		"nobody doubts a refusal": {[]Judgement{codeIsUnproven}, codeIsReal, Unclear, "", false, 2, 0, ""},
	} {
		asker, doubter := &inTurn{answers: tt.first}, &fakeCodeDoubter{says: tt.second, cost: 0.1}
		judge := &Judge{Asker: asker, Doubter: doubter, Budget: NewBudget(1), Now: time.Now}
		result, err := judge.Run(t.Context(), shopWithExport(t))
		if err != nil || len(result.Judgements) != 1 || len(result.Problems) > 0 {
			t.Fatalf("%s: %+v, %v", name, result, err)
		}
		got := result.Judgements[0]
		if err := got.Validate(); err != nil {
			t.Errorf("%s: the job that publishes would refuse the answer: %v", name, err)
		}
		if got.Verdict != tt.want || len(asker.asked) != tt.asked || len(doubter.asked) != tt.doubts {
			t.Errorf("%s: %+v; asked the first agent %d times and the second %d times", name, got, len(asker.asked), len(doubter.asked))
		}
		if (got.Second != nil) != (tt.doubts > 0) || (got.SecondLook() != "") != (tt.doubts > 0) {
			t.Errorf("%s: second look %+v, %q", name, got.Second, got.SecondLook())
		}
		if got.Second == nil {
			continue
		}
		if got.Second.Verdict != Verdict(tt.says) || len(got.Second.Proof) > 0 != tt.proven || got.Second.Before != Verdict(tt.before) || !strings.Contains(got.SecondLook(), got.Second.Reason) {
			t.Errorf("%s: second look %+v, %q", name, got.Second, got.SecondLook())
		}
		if claim := doubter.asked[0].Answers[0]; claim.Answer != Harmless || claim.Reason != because || len(claim.Proof) != 1 || doubter.asked[0].Refused != nil || len(doubter.asked[0].Places) != 1 {
			t.Errorf("%s: the second agent got %+v", name, doubter.asked[0])
		}
		if tt.proven {
			if refused := asker.asked[len(asker.asked)-1].Refused; len(refused) != 1 || !strings.Contains(refused[0], because) || !strings.Contains(refused[0], codeIsReal.Reason) {
				t.Errorf("%s: the last question does not show both sides: %q", name, refused)
			}
		}
	}
}

func TestAnAnswerSaysThatNobodyCouldDoubtIt(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		doubter fakeCodeDoubter
		budget  float64
		cost    float64
		asked   int
	}{
		"it broke down":          {fakeCodeDoubter{err: ErrBroken, cost: 0.1}, 1, 0.2, 1},
		"it left the answer out": {fakeCodeDoubter{cost: 0.1}, 1, 0.2, 1},
		"it made up a word":      {fakeCodeDoubter{says: Judgement{Verdict: "affected", Reason: because}, cost: 0.1}, 1, 0.2, 1},
		"no money is left":       {fakeCodeDoubter{says: codeIsReal}, 0.35, 0.1, 0},
	} {
		now, memory, request := time.Now(), judgements{}, shopWithExport(t)
		judge := &Judge{Asker: &inTurn{answers: []Judgement{codeIsHarmless}}, Doubter: &tt.doubter, Budget: NewBudget(tt.budget), Memory: memory, Now: func() time.Time { return now }}
		run := func() Judgement {
			result, err := judge.Run(t.Context(), request)
			if err != nil || len(result.Judgements) != 1 {
				t.Fatalf("%s: %+v, %v", name, result, err)
			}
			return result.Judgements[0]
		}
		got := run()
		if got.Verdict != Harmless || got.Second == nil || got.Second.Verdict != "" || !strings.Contains(got.SecondLook(), "but could not") || len(tt.doubter.asked) != tt.asked {
			t.Errorf("%s: %+v, second look %+v, asked %d times", name, got, got.Second, len(tt.doubter.asked))
		}
		if left := judge.Budget.left; left < tt.budget-tt.cost-0.001 || left > tt.budget-tt.cost+0.001 {
			t.Errorf("%s: $%.2f left", name, left)
		}

		// The answer is paid for, so the next run takes it. A week later, somebody looks.
		next := &fakeCodeDoubter{says: codeIsHarmless}
		judge.Doubter, judge.Budget = next, NewBudget(1)
		if run(); len(next.asked) != 0 {
			t.Errorf("%s: it was asked again on the same day", name)
		}
		now = now.Add(maxAgeNotSure)
		if got := run(); len(next.asked) != 1 || got.Second.Verdict != Verdict(Harmless) {
			t.Errorf("%s: a week later: %+v, asked %d times", name, got.Second, len(next.asked))
		}
	}
}

func TestADisputeAboutCodeIsRememberedAndShown(t *testing.T) {
	t.Parallel()
	memory, request := judgements{}, shopWithExport(t)
	doubter := &fakeCodeDoubter{says: codeIsReal}
	judge := &Judge{Asker: &inTurn{answers: []Judgement{codeIsHarmless}}, Doubter: doubter, Budget: NewBudget(1), Memory: memory, Now: time.Now}
	service := tracestest.Start(t)
	sender, err := traces.Open(service.Getenv("acme/shop"), httpx.New("test"), "")
	if err != nil {
		t.Fatal(err)
	}
	first, err := judge.Run(traces.With(t.Context(), sender), request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sender.Close(); err != nil {
		t.Fatal(err)
	}
	if want := "question: shop.py\n  Mendwire checks place 1\n  Mendwire checks the doubt about place 1\n  Mendwire checks place 1\n"; service.Tree() != want {
		t.Errorf("the service shows\n%s", service.Tree())
	}
	again, err := judge.Run(t.Context(), request)
	if err != nil || len(doubter.asked) != 1 || again.CostUSD != 0 || again.Judgements[0].Second == nil || !slices.Equal(again.Judgements[0].Second.Proof, first.Judgements[0].Second.Proof) {
		t.Errorf("the next run: %+v, asked %d times, %v", again, len(doubter.asked), err)
	}
	table := again.Table("acme/shop", "abc", request.Found, 5000)
	for _, want := range []string{"| not sure |", "One says that this is harmless", `A second agent does not agree, and has a proof. It says "real": ` + codeIsReal.Reason, "See [export.py:1](https://github.com/acme/shop/blob/abc/export.py#L1)"} {
		if !strings.Contains(table, want) {
			t.Errorf("the table does not have %q:\n%s", want, table)
		}
	}
}

func TestASavedSecondLookAtCodeIsChecked(t *testing.T) {
	t.Parallel()
	for name, second := range map[string]*Second{
		"a word of the other question": {Verdict: Affected},
		"another word before":          {Verdict: Verdict(Real), Before: NotAffected},
		"a key in the reason":          {Verdict: Verdict(Real), Reason: "The key is ghp_" + strings.Repeat("a1", 18)},
		"a search":                     {Verdict: Verdict(Real), Reason: because, Proof: []Proof{{Search: "nothing"}}},
		"a file outside":               {Verdict: Verdict(Real), Reason: because, Proof: []Proof{{File: "../a.py", Line: 1}}},
	} {
		judgement := codeIsHarmless
		if judgement.Second = second; judgement.Validate() == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
