package agent

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/plan"
	"github.com/yezz123/mendwire/internal/triage"
)

var offered = plan.Offer{MoneyUSD: 2, AtOnce: 4, Projects: []plan.Project{{Name: "acme/shop"}}, Jobs: []plan.Offered{
	{Number: 1, Repository: "acme/shop", Kind: plan.Questions, Waiting: 3, MostUSD: 2},
	{Number: 2, Repository: "acme/shop", Kind: plan.Updates, Waiting: 1},
}}

func TestAnyModelCanPlan(t *testing.T) {
	t.Parallel()
	good := in{"why": "The shop is public.", "jobs": []in{{"job": 1, "usd": 1.5, "why": "It is critical.", "look_again": true}}, "left_out": []in{{"job": 2, "why": "Nothing is urgent."}}}
	wrong := in{"why": "", "jobs": []in{{"job": 9}}, "left_out": []in{}}
	h, bodies := provider(t, calls(submitTool, wrong), calls(submitTool, good))
	h.Config.Team.Enabled = true // a lead works alone, also next to a team
	planner := &Planner{h}
	if err := planner.Ready(); err != nil {
		t.Fatal(err)
	}
	reply, cost, err := planner.Plan(t.Context(), offered, 1)
	if err != nil || cost < 0.19 || len(reply.Jobs) != 1 || reply.Jobs[0].USD != 1.5 || !reply.Jobs[0].LookAgain || len(reply.LeftOut) != 1 {
		t.Fatalf("%+v for $%.2f, %v", reply, cost, err)
	}
	if first := (*bodies)[0]; strings.Contains(first, readTool) || strings.Contains(first, searchTool) || strings.Contains(first, token) {
		t.Errorf("the lead can read files, or sees a token:\n%s", first)
	}
	if !strings.Contains((*bodies)[1], "there is no job 9") {
		t.Error("the lead does not hear what is wrong with its plan")
	}
}

func TestALeadWithoutAPlanStillCosts(t *testing.T) {
	t.Parallel()
	h, _ := provider(t, says("I will not plan this."))
	reply, cost, err := (&Planner{h}).Plan(t.Context(), offered, 1)
	if !errors.Is(err, triage.ErrUnfinished) || cost <= 0 || len(reply.Jobs) != 0 {
		t.Errorf("%+v for $%.2f, %v", reply, cost, err)
	}
}

// Claude Code can always read the folder that it runs in.
func TestTheLeadRunsInAnEmptyFolder(t *testing.T) {
	t.Parallel()
	h := host(script(`cat > /dev/null; test -z "$(ls -A)" && echo '{"subtype":"success","structured_output":{"why":"","jobs":[{"job":1}],"left_out":[]}}'`), "k")
	h.Config.Team.Enabled = true
	h.Config.Plan.Model = "claude-sonnet-5-6"
	planner := &Planner{h}
	if err := planner.Ready(); err != nil {
		t.Fatal(err)
	}
	if reply, _, err := planner.Plan(t.Context(), offered, 1); err != nil || len(reply.Jobs) != 1 {
		t.Errorf("%+v, %v", reply, err)
	}
	if left, err := os.ReadDir("."); err != nil || len(left) == 0 {
		t.Errorf("this test runs in the wrong folder: %v", err)
	}
	h.Config.Plan.Model = "nobody/m"
	if (&Planner{h}).Ready() == nil {
		t.Error("a model of an unknown provider is ready")
	}
}

func TestTheBackupOfTriagePlansToo(t *testing.T) {
	t.Parallel()
	answer := calls(submitTool, in{"why": "", "jobs": []in{{"job": 1}}, "left_out": []in{}})
	h, asked := models(t, map[string][]string{"one": {down}, "two": {answer}})
	reply, _, err := (&Planner{h}).Plan(t.Context(), offered, 1)
	if err != nil || len(reply.Jobs) != 1 || reply.Model != "two/m" {
		t.Fatalf("%+v, %v", reply, err)
	}
	if len(reply.Notes) != 1 || !strings.Contains(reply.Notes[0], "one/m could not be used") || strings.Contains(reply.Notes[0], "sk-one") {
		t.Errorf("the notes are %q", reply.Notes)
	}

	h.Config.Plan.Model = "one/m" // a model that somebody chose for the plan has no backup
	reply, _, err = (&Planner{h}).Plan(t.Context(), offered, 1)
	if err == nil || asked("two") != 1 || reply.Model != "one/m" {
		t.Errorf("%+v, %v, and the other model was asked %d times", reply, err, asked("two"))
	}
}
