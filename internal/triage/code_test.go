package triage

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/gittest"
	"github.com/yezz123/mendwire/internal/model"
)

// fakeJudge answers with the text of a rule's name.
type fakeJudge struct {
	mu     sync.Mutex
	asked  []CodeQuestion
	answer map[string]Judgement
	cost   float64
	err    error
}

func (f *fakeJudge) AskAboutCode(_ context.Context, _ string, question CodeQuestion, _ float64) (CodeReply, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, question)
	reply := CodeReply{Judgements: map[int]Judgement{}, CostUSD: f.cost}
	if len(question.Models) > 0 {
		reply.Model = question.Models[0]
	}
	for _, place := range question.Places {
		if answer, known := f.answer[place.Rule]; known {
			reply.Judgements[place.Number] = answer
		}
	}
	return reply, f.err
}

type judgements map[string]Judgement

func (j judgements) Judgement(key string) (Judgement, bool) {
	judgement, known := j[key]
	return judgement, known
}

func (j judgements) SaveJudgement(key string, judgement Judgement) { j[key] = judgement }

const (
	shop = `from flask import request

def find(cursor):
    number = request.args["number"]
    cursor.execute("SELECT * FROM orders WHERE id = " + number)

def ordered(cursor, column):
    if column not in SORTABLE:
        return []
    cursor.execute("SELECT * FROM orders ORDER BY " + column)
`
	because = "It is explained in this sentence."
)

func inShop(rule string, line int, severity model.Severity) model.Weakness {
	return model.Weakness{Tool: "opengrep", Rule: rule, Title: "Input becomes a part of an SQL command.", File: "shop.py", Line: line, Severity: severity}
}

func proves(verdict CodeVerdict, line int, text string) Judgement {
	return Judgement{Verdict: verdict, Reason: because, Proof: []Proof{{File: "shop.py", Line: line, Text: text}}, Rule: "made up", Unfinished: true}
}

func TestTheAgentJudgesPlacesInTheCode(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	const above = 20 // lines, so that an edit at the top is far away
	write := func(top, text string) {
		gittest.Write(t, dir, "shop.py", top+strings.Repeat("#\n", above)+text)
		gittest.Write(t, dir, "README.md", "if column not in SORTABLE: is a check\n")
	}
	write("", shop)
	now := time.Date(2026, 12, 25, 9, 0, 0, 0, time.UTC)
	asker := &fakeJudge{cost: 0.1, answer: map[string]Judgement{
		"opengrep/a": proves(Real, 1, `number = request.args["number"]`), // the number of the line is wrong
		"opengrep/b": proves(Harmless, 8, "if column not in SORTABLE:"),
	}}
	memory := judgements{}
	judge := &Judge{Asker: asker, Models: []string{"test/m"}, Budget: NewBudget(10), Memory: memory, Now: func() time.Time { return now }}
	request := CodeRequest{Repository: "acme/shop", Dir: dir, Found: []model.Weakness{inShop("b", above+10, model.SeverityMedium), inShop("a", above+5, model.SeverityHigh)}, Notes: "The shop is public."}
	step := func(name string, questions int) Judged {
		t.Helper()
		result, err := judge.Run(t.Context(), request)
		if err != nil || len(result.Judgements) != 2 || result.Waiting != 0 || len(result.Problems) != 0 || len(asker.asked) != questions {
			t.Fatalf("%s: %d questions, %+v, %v", name, len(asker.asked), result, err)
		}
		return result
	}
	result := step("first", 1)
	want := Judgement{Rule: "opengrep/a", File: "shop.py", Line: above + 5, Verdict: Real, Reason: because, Asked: now, Model: "test/m"}
	got := result.Judgements[1]
	if len(got.Proof) != 1 || got.Proof[0].Line != above+4 {
		t.Errorf("the proof is %+v", got.Proof)
	}
	if got.Proof = nil; got.Rule != want.Rule || got.Line != want.Line || got.Verdict != want.Verdict || got.Unfinished || !got.Asked.Equal(now) || got.Model != want.Model {
		t.Errorf("got %+v, want %+v", got, want)
	}
	asked := asker.asked[0]
	if asked.File != "shop.py" || asked.Places[0].Rule != "opengrep/a" || !strings.Contains(asked.Places[0].Code, "\n25:     cursor.execute(") || asked.Notes != request.Notes {
		t.Errorf("the question is %+v", asked)
	}

	step("the same day", 1)
	write("\n\n", shop)
	request.Found[0].Line, request.Found[1].Line = above+12, above+7
	if moved := step("the lines moved", 1).Judgements[1]; moved.Line != above+7 || moved.Proof[0].Line != above+6 {
		t.Errorf("after the lines moved: %+v", moved)
	}
	write("\n\n", strings.Replace(shop, "return []", "pass", 1))
	step("the code around it changed", 2)
	request.Notes = "The shop is internal."
	step("the notes changed", 3)
	now = now.Add(MaxAge)
	step("a month later", 4)
	judge.Models = []string{"test/other"}
	step("another model", 5)
	write("\n\n", shop+"\n# more\n")
	if step("the code changed again", 6); len(memory) == 0 {
		t.Error("nothing is remembered")
	}
}

func TestAJudgementNeedsAProof(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		says    Judgement
		refused string
	}{
		"no proof":             {Judgement{Verdict: Real, Reason: because}, `"real" needs a proof`},
		"no reason":            {Judgement{Verdict: Unclear}, "the reason is missing or too short"},
		"another word":         {proves("affected", 8, "if column not in SORTABLE:"), `the answer must be "real", "harmless" or "not sure"`},
		"a line that is not":   {proves(Harmless, 8, "if column in ALLOWED:"), "shop.py does not contain"},
		"only the line itself": {proves(Harmless, 10, `cursor.execute("SELECT * FROM orders ORDER BY " + column)`), "the line that the rule found does not show that it is harmless"},
		"a document":           {Judgement{Verdict: Harmless, Reason: because, Proof: []Proof{{File: "README.md", Text: "if column not in SORTABLE:"}}}, "README.md is documentation"},
		"outside":              {Judgement{Verdict: Real, Reason: because, Proof: []Proof{{File: "../shop.py", Text: "import"}}}, "is not inside the project"},
		"a search":             {Judgement{Verdict: Harmless, Reason: because, Proof: []Proof{{Search: "nothing here"}}}, "only lines of the project count"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			gittest.Write(t, dir, "shop.py", shop)
			gittest.Write(t, dir, "README.md", "if column not in SORTABLE: is a check\n")
			asker := &fakeJudge{answer: map[string]Judgement{"opengrep/b": tt.says}}
			judge := &Judge{Asker: asker, Budget: NewBudget(1), Now: time.Now}
			result, err := judge.Run(t.Context(), CodeRequest{Dir: dir, Found: []model.Weakness{inShop("b", 10, model.SeverityHigh)}})
			if err != nil || len(result.Judgements) != 1 || result.Judgements[0].Verdict != Unclear || !strings.Contains(result.Judgements[0].Reason, tt.refused) {
				t.Fatalf("%+v, %v", result, err)
			}
			if len(asker.asked) != 2 || len(asker.asked[1].Refused) != 1 || !strings.Contains(asker.asked[1].Refused[0], "place 1: "+tt.refused[:10]) && !strings.Contains(asker.asked[1].Refused[0], tt.refused) {
				t.Errorf("the questions: %+v", asker.asked)
			}
		})
	}
}

func TestWhatTheAgentDidNotJudgeIsCounted(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	gittest.Write(t, dir, "shop.py", shop)
	found := []model.Weakness{inShop("a", 5, model.SeverityHigh)}
	now := time.Now()
	run := func(judge *Judge, request CodeRequest) Judged {
		t.Helper()
		judge.Now = func() time.Time { return now }
		result, err := judge.Run(t.Context(), request)
		if err != nil || len(result.Judgements) != 0 || result.Waiting != 1 {
			t.Fatalf("%+v, %v", result, err)
		}
		return result
	}
	asker := &fakeJudge{answer: map[string]Judgement{"opengrep/a": proves(Real, 4, "number = request.args")}}
	if got := run(&Judge{Asker: asker, Budget: NewBudget(1)}, CodeRequest{Dir: dir, Found: found, Closed: []string{"shop.py"}}); len(asker.asked) != 0 || !slices.Equal(got.Problems, []string{"shop.py: the agent must not read this file, because it seems to hold a secret"}) {
		t.Errorf("a closed file: %d questions, %q", len(asker.asked), got.Problems)
	}
	if got := run(&Judge{Asker: asker, Budget: NewBudget(0.1)}, CodeRequest{Dir: dir, Found: found}); len(asker.asked) != 0 || len(got.Problems) != 0 {
		t.Errorf("no money: %d questions, %q", len(asker.asked), got.Problems)
	}
	gone := []model.Weakness{{Tool: "opengrep", Rule: "a", File: "gone.py", Line: 1}}
	if got := run(&Judge{Asker: asker, Budget: NewBudget(1)}, CodeRequest{Dir: dir, Found: gone}); !slices.Equal(got.Problems, []string{"gone.py: the file cannot be read"}) {
		t.Errorf("a file that is gone: %q", got.Problems)
	}

	// What does not finish with all the money rests for a while.
	stuck, memory := &fakeJudge{cost: 0.9, err: ErrUnfinished}, judgements{}
	judge := &Judge{Asker: stuck, Budget: NewBudget(10), Memory: memory}
	if got := run(judge, CodeRequest{Dir: dir, Found: found}); got.CostUSD != 0.9 || !slices.Equal(got.Problems, []string{"shop.py: the agent did not finish"}) {
		t.Errorf("unfinished: %+v", got)
	}
	if got := run(judge, CodeRequest{Dir: dir, Found: found}); len(stuck.asked) != 1 || got.CostUSD != 0 || !strings.Contains(strings.Join(got.Problems, ""), "so it tries again on") {
		t.Errorf("the next day: %d questions, %+v", len(stuck.asked), got)
	}
	now = now.Add(maxAgeNotSure)
	if run(judge, CodeRequest{Dir: dir, Found: found}); len(stuck.asked) != 2 {
		t.Errorf("a week later: %d questions", len(stuck.asked))
	}

	ctx, stop := context.WithCancel(t.Context())
	stop()
	if _, err := judge.Run(ctx, CodeRequest{Dir: dir, Found: found}); !errors.Is(err, context.Canceled) {
		t.Errorf("stopped: %v", err)
	}
}

func TestTheTableOfJudgements(t *testing.T) {
	t.Parallel()
	found := []model.Weakness{inShop("a", 5, model.SeverityHigh), inShop("b", 10, model.SeverityHigh), inShop("c", 11, model.SeverityHigh)}
	judged := Judged{Judgements: []Judgement{
		{Rule: "opengrep/a", File: "shop.py", Line: 5, Verdict: Harmless, Reason: "A | list."},
		{Rule: "opengrep/b", File: "shop.py", Line: 10, Verdict: Real, Reason: "It comes from the address.", Proof: []Proof{{File: "shop.py", Line: 9}, {File: "a.py", Line: 1}}},
		{Rule: "opengrep/c", File: "shop.py", Line: 12, Verdict: Real, Reason: "This place is accepted by now."},
	}}
	const head = "| The agent says | Where | Problem | Why |\n| --- | --- | --- | --- |\n" +
		"| real | [shop.py:10](https://github.com/acme/shop/blob/abc/shop.py#L10) | `b` | It comes from the address. See [shop.py:9](https://github.com/acme/shop/blob/abc/shop.py#L9), [a.py:1](https://github.com/acme/shop/blob/abc/a.py#L1) |\n"
	if got, want := judged.Table("acme/shop", "abc", found, 1000), head+"| harmless, not confirmed | [shop.py:5](https://github.com/acme/shop/blob/abc/shop.py#L5) | `a` | A \\| list. |\n"; got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
	if got, want := judged.Table("acme/shop", "abc", found, len(head)), head+"\nand 1 more answer.\n"; got != want {
		t.Errorf("without room, got:\n%s\nwant:\n%s", got, want)
	}
	if got := (Judged{}).Table("acme/shop", "abc", found, 1000); got != "" {
		t.Errorf("without answers, got %q", got)
	}
}
