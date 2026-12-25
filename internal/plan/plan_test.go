package plan

import (
	"fmt"
	"math"
	"strings"
	"testing"
)

func TestTheLeadCanOnlyChooseWhatIsOffered(t *testing.T) {
	t.Parallel()
	offer := Offer{Jobs: []Offered{{Number: 1}, {Number: 2}, {Number: 3}}}
	for name, tt := range map[string]struct {
		reply Reply
		want  string
	}{
		"a good plan":         {Reply{Jobs: []Choice{{Number: 2, USD: 1}}, LeftOut: []Choice{{Number: 1, Why: "It is an internal tool."}}}, "<nil>"},
		"a job is not named":  {Reply{Jobs: []Choice{{Number: 2}}}, "<nil>"},
		"only left out":       {Reply{LeftOut: []Choice{{Number: 1, Why: "Not today."}}}, "<nil>"},
		"an unknown job":      {Reply{Jobs: []Choice{{Number: 7}}}, "there is no job 7"},
		"an unknown one out":  {Reply{Jobs: []Choice{{Number: 1}}, LeftOut: []Choice{{Number: 0, Why: "Not today."}}}, "there is no job 0"},
		"a job twice":         {Reply{Jobs: []Choice{{Number: 1}, {Number: 1}}}, "job 1 is in the plan twice"},
		"a job in and out":    {Reply{Jobs: []Choice{{Number: 1}}, LeftOut: []Choice{{Number: 1, Why: "Not today."}}}, "job 1 is in the plan twice"},
		"left out in silence": {Reply{Jobs: []Choice{{Number: 1}}, LeftOut: []Choice{{Number: 2, Why: " \n"}}}, "say why job 2 is left out"},
		"an empty plan":       {Reply{Why: "There is nothing to do."}, "the plan has no jobs"},
	} {
		if got := fmt.Sprint(tt.reply.Check(offer)); got != tt.want {
			t.Errorf("%s: %s, want %s", name, got, tt.want)
		}
	}
}

func TestAPlanIsCleanedBeforeAnyoneSeesIt(t *testing.T) {
	t.Parallel()
	const key = "ghp_abcdefghijklmnopqrstuvwxyz"
	reply := Reply{Why: "The shop\n\ncomes   first.", Jobs: []Choice{
		{Number: 1, USD: -4, Why: "It uses " + key}, {Number: 2, USD: math.Inf(1), Why: strings.Repeat("long ", maxWhy)}, {Number: 3, USD: math.NaN()},
	}}
	if err := reply.Check(Offer{Jobs: []Offered{{Number: 1}, {Number: 2}, {Number: 3}}}); err != nil {
		t.Fatal(err)
	}
	if reply.Why != "The shop comes first." || strings.Contains(reply.Jobs[0].Why, key) || len([]rune(reply.Jobs[1].Why)) != maxWhy {
		t.Errorf("the texts are %+v", reply)
	}
	for _, choice := range reply.Jobs {
		if choice.USD != 0 {
			t.Errorf("job %d gets $%v", choice.Number, choice.USD)
		}
	}
}

// The results of a run come from a job that also ran code of the projects.
func TestARecordFromOutsideIsChecked(t *testing.T) {
	t.Parallel()
	good := func() *Record {
		return &Record{Model: "test/m", CostUSD: 0.1, Steps: []Step{{Job: Job{"acme/shop", Questions, Serious}, By: ByLead, State: Finished, CostUSD: 0.4}}}
	}
	for name, tt := range map[string]struct {
		change func(*Record)
		want   string
	}{
		"nothing":           {func(*Record) {}, "<nil>"},
		"a repository":      {func(r *Record) { r.Steps[0].Repository = "../shop" }, `the plan has the unknown job ["../shop" "questions" "serious"]`},
		"a kind":            {func(r *Record) { r.Steps[0].Kind = "deploy" }, `the plan has the unknown job ["acme/shop" "deploy" "serious"]`},
		"a part":            {func(r *Record) { r.Steps[0].Part = "all" }, `the plan has the unknown job ["acme/shop" "questions" "all"]`},
		"a state":           {func(r *Record) { r.Steps[0].State = "merged" }, `the plan has a step with the unknown state "lead" or "merged"`},
		"who decided":       {func(r *Record) { r.Steps[0].By = "admin" }, `the plan has a step with the unknown state "admin" or "done"`},
		"a long text":       {func(r *Record) { r.Steps[0].Result = strings.Repeat("a", 3*maxResult) }, "the plan has a text that is too long"},
		"money from nobody": {func(r *Record) { r.CostUSD = -1 }, "the plan has a cost that is no amount of money"},
		"money without end": {func(r *Record) { r.Steps[0].CostUSD = math.Inf(1) }, "the plan has a cost that is no amount of money"},
		"too many steps":    {func(r *Record) { r.Steps = make([]Step, maxSteps+1) }, "the plan has 5001 steps"},
	} {
		record := good()
		tt.change(record)
		if got := fmt.Sprint(record.Check()); got != tt.want {
			t.Errorf("%s: %s, want %s", name, got, tt.want)
		}
	}
	if err := (*Record)(nil).Check(); err != nil {
		t.Errorf("a run without a plan: %v", err)
	}
}
