package triage

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/gittest"
	"github.com/yezz123/mendwire/internal/model"
)

// judges answers about code with the first of the models that a question names.
type judges struct {
	says  map[string]Judgement
	fails map[string]error
	asked []string
	last  CodeQuestion
}

func (j *judges) AskAboutCode(_ context.Context, _ string, question CodeQuestion, _ float64) (CodeReply, error) {
	name := question.Models[0]
	j.asked, j.last = append(j.asked, strings.TrimPrefix(name, "test/")), question
	reply := CodeReply{CostUSD: 0.1, Model: name, Judgements: map[int]Judgement{}}
	for _, place := range question.Places {
		reply.Judgements[place.Number] = j.says[name]
	}
	return reply, j.fails[name]
}

func (j *judges) DoubtCode(context.Context, string, SecondCodeQuestion, float64) (CodeReply, error) {
	return CodeReply{CostUSD: 0.1, Model: "other/m", Judgements: map[int]Judgement{1: j.says["other/m"]}, Notes: []string{"test/first could not be used: it is down"}}, nil
}

// aboutShop returns a request about one line of the shop.
func aboutShop(t *testing.T, line int) CodeRequest {
	t.Helper()
	dir := t.TempDir()
	gittest.Write(t, dir, "shop.py", shop)
	return CodeRequest{Dir: dir, Found: []model.Weakness{inShop("a", line, model.SeverityHigh)}}
}

func TestTheNextModelJudgesWhatStaysOpen(t *testing.T) {
	t.Parallel()
	mistake := proves(Real, 4, `number = request.args["number"]`)
	unproven, unclear := proves(Real, 1, "gone"), Judgement{Verdict: Unclear, Reason: because}
	for name, tt := range map[string]struct {
		small, large Judgement
		fails        map[string]error
		off          bool
		asked        string
		want         CodeVerdict
		model, note  string
	}{
		"unclear":                   {small: unclear, large: mistake, asked: "small large", want: Real, model: "test/large"},
		"unclear, without a switch": {small: unclear, large: mistake, off: true, asked: "small", want: Unclear, model: "test/small"},
		"no good proof":             {small: unproven, large: mistake, asked: "small small large", want: Real, model: "test/large"},
		"nobody has a good proof":   {small: unproven, large: unproven, asked: "small small large large", want: Unclear, model: "test/large"},
		"it does not finish":        {fails: map[string]error{"test/small": ErrUnfinished}, large: mistake, asked: "small large", want: Real, model: "test/large"},
		"the next one is down": {
			small: unclear, fails: map[string]error{"test/large": errors.New("the provider is down")}, asked: "small large", want: Unclear, model: "test/small",
			note: "shop.py: another model should have looked too, but could not: the provider is down",
		},
	} {
		asker, memory := &judges{says: map[string]Judgement{"test/small": tt.small, "test/large": tt.large}, fails: tt.fails}, judgements{}
		judge := &Judge{Asker: asker, Models: []string{"test/small", "test/large"}, BackupWhenNotSure: !tt.off, Budget: NewBudget(5), Memory: memory, Now: time.Now}
		request := aboutShop(t, 5)
		got, err := judge.Run(t.Context(), request)
		if err != nil || len(got.Problems) > 0 || len(got.Judgements) != 1 || got.Judgements[0].Verdict != tt.want || got.Judgements[0].Model != tt.model {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
		if asked := strings.Join(asker.asked, " "); asked != tt.asked || len(asker.last.Refused) > 0 && !strings.HasSuffix(tt.asked, "large large") {
			t.Errorf("%s: asked %s, and the last time with %q", name, asked, asker.last.Refused)
		}
		if notes := strings.Join(got.Notes, "\n"); notes != tt.note {
			t.Errorf("%s: notes %q", name, notes)
		}
		before := len(asker.asked)
		if again, err := judge.Run(t.Context(), request); err != nil || len(asker.asked) != before || len(again.Judgements) != 1 {
			t.Errorf("%s: a day later: %+v, %v", name, again, err)
		}
	}
}

func TestATableNamesTheModelsWhenThereAreSeveral(t *testing.T) {
	t.Parallel()
	found := []model.Weakness{inShop("a", 5, model.SeverityHigh), inShop("b", 10, model.SeverityHigh)}
	judged := Judged{Judgements: []Judgement{
		{Rule: "opengrep/a", File: "shop.py", Line: 5, Verdict: Real, Reason: because, Model: "test/small"},
		{Rule: "opengrep/b", File: "shop.py", Line: 10, Verdict: Real, Reason: because, Model: "test/large"},
	}}
	if table := judged.Table("acme/shop", "abc", found, 5000); !strings.Contains(table, because+" Answered by `test/small`. |") || !strings.Contains(table, because+" Answered by `test/large`. |") {
		t.Error(table)
	}
	judged.Judgements[1].Model = "test/small"
	if table := judged.Table("acme/shop", "abc", found, 5000); strings.Contains(table, "Answered by") {
		t.Errorf("one model alone is named:\n%s", table)
	}
}

func TestASecondLookAtCodeNamesItsModel(t *testing.T) {
	t.Parallel()
	harmless := proves(Harmless, 8, "if column not in SORTABLE:")
	asker := &judges{says: map[string]Judgement{"test/m": harmless, "other/m": harmless}}
	judge := &Judge{Asker: asker, Doubter: asker, Models: []string{"test/m"}, Budget: NewBudget(5), Now: time.Now}
	got, err := judge.Run(t.Context(), aboutShop(t, 10))
	if err != nil || len(got.Judgements) != 1 {
		t.Fatalf("%+v, %v", got, err)
	}
	if says := got.Judgements[0].SecondLook(); says != "A second agent with the model other/m looked too, and came to the same answer." {
		t.Error(says)
	}
	if want := []string{"shop.py: test/first could not be used: it is down"}; !slices.Equal(got.Notes, want) {
		t.Errorf("notes %q", got.Notes)
	}
}
