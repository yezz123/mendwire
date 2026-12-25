package pipeline

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/fix"
	"github.com/yezz123/mendwire/internal/gittest"
	"github.com/yezz123/mendwire/internal/plan"
	"github.com/yezz123/mendwire/internal/scan"
	"github.com/yezz123/mendwire/internal/source"
	"github.com/yezz123/mendwire/internal/steer"
	"github.com/yezz123/mendwire/internal/triage"
)

// asksFirst returns a control without a person.
func asksFirst(approved ...string) *steer.Control {
	control := steer.New(false)
	control.AskFirst(steer.Rules{Kinds: steer.Kinds, Approved: approved})
	return control
}

func summaryOf(t *testing.T, result bundle.Bundle) string {
	t.Helper()
	var out strings.Builder
	if err := Summary(&out, config.Default(), result); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

func TestARepairNeedsAYes(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		approved []string
		works    bool
	}{
		"without one": {nil, false}, "for another package": {[]string{"repair:acme/web:next"}, false}, "for this one": {[]string{"repair:acme/web:ui"}, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			prompts := 0
			fake := &tools{claude: func(dir string) (string, error) {
				prompts++
				gittest.Write(t, dir, "code.txt", "uses ui 2\n")
				return `{"subtype":"success","result":"Moved to the new API.","total_cost_usd":0.25}`, nil
			}}
			got, dir := runWith(t, fake, func(cfg *config.Config) { cfg.Repositories[0].Test = []string{needsNewCode} }, func(p *Pipeline) { p.Steer = asksFirst(tt.approved...) })
			fixed := got.Fixes[0]
			if fixed.Patch == "" || (fixed.Agent != nil) != tt.works || (prompts > 0) != tt.works {
				t.Errorf("after %d prompts: %+v", prompts, fixed)
			}
			result, err := bundle.Read(dir)
			if err != nil {
				t.Fatal(err)
			}
			want := steer.Held{Kind: steer.Repair, Repository: "acme/web", Subject: "ui", MostUSD: 4, Why: steer.NeedsYes}
			if !tt.works && !slices.Equal(result.Held, []steer.Held{want}) || tt.works && result.Held != nil {
				t.Errorf("held: %+v", result.Held)
			}
			text := summaryOf(t, result)
			for _, part := range []string{"| repair | acme/web: ui | $4.00 | It needs a yes, and nobody was there to ask. |", "`--approve repair:acme/web:ui`"} {
				if strings.Contains(text, part) == tt.works {
					t.Errorf("%q in the summary: %v\n%s", part, tt.works, text)
				}
			}
		})
	}
}

func TestAPersonStopsARepair(t *testing.T) {
	t.Parallel()
	control, attempts := steer.New(true), 0
	fake := &tools{claude: func(dir string) (string, error) {
		attempts++
		gittest.Write(t, dir, "code.txt", "half of it\n")
		if jobs := control.Jobs(); len(jobs) != 1 || jobs[0].Kind != steer.Repair || jobs[0].Subject != "ui" || !control.Stop(jobs[0].ID) {
			t.Errorf("jobs: %+v", jobs)
		}
		return "", errors.New("claude: signal: killed")
	}}
	got, dir := runWith(t, fake, func(cfg *config.Config) { cfg.Repositories[0].Test = []string{needsNewCode} }, func(p *Pipeline) { p.Steer, p.Agent.Steer = control, control })
	fixed := got.Fixes[0]
	if attempts != 1 || fixed.Agent == nil || fixed.Agent.Changed || !strings.Contains(fixed.Agent.Error, "a person stopped the agent") {
		t.Errorf("after %d attempts: %+v", attempts, fixed.Agent)
	}
	if fixed.Patch == "" || strings.Contains(patch(t, dir, fixed), "half of it") {
		t.Error("the update has to stay, without what the agent began")
	}
	result, err := bundle.Read(dir)
	if err != nil || len(result.Held) != 1 || result.Held[0].Why != steer.Stopped || !strings.Contains(summaryOf(t, result), "A person stopped it. It cost $2.00.") {
		t.Errorf("held: %+v, %v", result.Held, err)
	}
}

func TestAWorkaroundNeedsAYes(t *testing.T) {
	t.Parallel()
	for _, approved := range []string{"question", "workaround:acme/web:ui/CVE-1"} {
		fake, control := claudeWrites(t, "code.txt", goodWorkaround), asksFirst("question", approved)
		got, _ := runWith(t, fake, func(cfg *config.Config) {
			cfg.Triage.Mode, cfg.Repositories[0].Test = config.TriageLead, []string{"grep -q 'uses ui 1' code.txt"}
		}, func(p *Pipeline) {
			p.Engine = &scan.Engine{Sources: []source.Source{unfixed{"CVE-1"}}}
			p.Triager = &triage.Triager{Asker: &reader{}, Budget: triage.NewBudget(5), Now: time.Now, Steer: control}
			p.Steer = control
		})
		if len(got.Fixes) != 1 || len(got.Triage.Answers) != 1 {
			t.Fatalf("with %s: %+v", approved, got)
		}
		status, held := got.Fixes[0].Outcome.Status, control.Held()
		if approved == "question" {
			if len(fake.prompts) != 0 || got.Fixes[0].Patch != "" || !strings.Contains(got.Fixes[0].Skipped, "needs the yes of a person") || len(held) != 1 || held[0].Approval() != "workaround:acme/web:ui/CVE-1" {
				t.Errorf("without a yes: %+v, held %+v", got.Fixes[0], held)
			}
		} else if status != fix.StatusWorkaround || held != nil {
			t.Errorf("with a yes: %+v, held %+v", got.Fixes[0].Outcome, held)
		}
	}
}

func TestAHintReachesTheLead(t *testing.T) {
	t.Parallel()
	const hint = "The API goes offline tomorrow | start with the web"
	control := steer.New(true)
	asker := &asking{then: func(name string) {
		if name == "acme/api bad-1" && !control.Hint(hint) {
			t.Error("the lead does not listen")
		}
	}}
	planner := &planning{}
	planner.plan = func(offer plan.Offer) (plan.Reply, error) {
		named := numbers(t, offer)
		if len(planner.offers) == 1 { // it does not want to look again
			return plan.Reply{Why: "First the bad one.", Jobs: named("acme/api questions serious"), LeftOut: named("acme/api questions rest", "acme/web questions rest", "acme/web questions serious")}, nil
		}
		return plan.Reply{Why: "As the person says.", Jobs: named("acme/web questions serious")}, nil
	}
	result := led{uses: twoProjects, money: 2, planner: planner, adjust: func(p *Pipeline) { p.Steer = control }}.run(t, asker)
	if len(planner.offers) != 2 || planner.offers[0].PersonSays != nil || !slices.Equal(planner.offers[1].PersonSays, []string{hint}) {
		t.Fatalf("the lead got %+v", planner.offers)
	}
	if got, want := strings.Join(asker.asked, ", "), "acme/api bad-1, acme/web bad-2"; got != want {
		t.Errorf("the questions were %s, want %s", got, want)
	}
	if !slices.Equal(result.Plan.Hints, []string{hint}) || !strings.Contains(summaryOf(t, result), `A person told the lead: The API goes offline tomorrow \| start with the web`) {
		t.Errorf("the summary:\n%s", summaryOf(t, result))
	}
	if control.Listens() {
		t.Error("the run is over, and somebody still listens")
	}
}

func TestAPlanNeedsAYes(t *testing.T) {
	t.Parallel()
	asker, planner := &asking{}, &planning{plan: func(plan.Offer) (plan.Reply, error) { return plan.Reply{}, errors.New("nobody allowed this") }}
	result := led{uses: twoProjects, money: 0.9, planner: planner, adjust: func(p *Pipeline) { p.Steer = asksFirst("question") }}.run(t, asker)
	if len(planner.offers) != 0 || len(asker.asked) == 0 || !strings.Contains(result.Plan.Note, "the job needs the yes of a person") {
		t.Errorf("%d offers, %d questions, %+v", len(planner.offers), len(asker.asked), result.Plan)
	}
	if len(result.Held) != 1 || result.Held[0].Kind != steer.Plan || !strings.Contains(summaryOf(t, result), "`--approve plan`") {
		t.Errorf("held: %+v", result.Held)
	}
}

func TestAnAnswerToAReviewNeedsAYes(t *testing.T) {
	t.Parallel()
	for _, approved := range []string{"repair", "review:acme/web:ui"} {
		fake, control := claudeWrites(t, "code.txt", "uses ui 2\n"), asksFirst(approved)
		fixed, dir := runAskedWith(t, fake, nil, nil, asksForMore, func(p *Pipeline) { p.Steer = control })
		result, err := bundle.Read(dir)
		if err != nil {
			t.Fatal(err)
		}
		if approved != "repair" {
			if fixed.Review == nil || fixed.Review.Problem != "" || result.Held != nil {
				t.Errorf("with a yes: %+v, held: %+v", fixed, result.Held)
			}
			continue
		}
		want := steer.Held{Kind: steer.Review, Repository: "acme/web", Subject: "ui", MostUSD: 2, Why: steer.NeedsYes}
		if fixed.Review != nil || len(fake.prompts) != 0 || !strings.Contains(fixed.Skipped, "nobody has said yes") || !slices.Equal(result.Held, []steer.Held{want}) {
			t.Errorf("without a yes: %+v, held: %+v", fixed, result.Held)
		}
	}
}

func TestAPersonStopsAnAnswerToAReview(t *testing.T) {
	t.Parallel()
	control := steer.New(true)
	fake := &tools{claude: func(dir string) (string, error) {
		gittest.Write(t, dir, "code.txt", "half of it\n")
		if jobs := control.Jobs(); len(jobs) != 1 || jobs[0].Kind != steer.Review || !control.Stop(jobs[0].ID) {
			t.Errorf("jobs: %+v", jobs)
		}
		return "", errors.New("claude: signal: killed")
	}}
	fixed, dir := runAskedWith(t, fake, nil, nil, asksForMore, func(p *Pipeline) { p.Steer, p.Agent.Steer = control, control })
	if fixed.Review == nil || fixed.Review.Patch != "" || fixed.Review.Problem != "a person stopped the agent before it was done" {
		t.Errorf("fix = %+v, review = %+v", fixed, fixed.Review)
	}
	if result, err := bundle.Read(dir); err != nil || len(result.Held) != 1 || result.Held[0].Why != steer.Stopped {
		t.Errorf("held: %+v, %v", result.Held, err)
	}
}
