package pipeline

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/gittest"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/plan"
	"github.com/yezz123/mendwire/internal/scanner"
	"github.com/yezz123/mendwire/internal/steer"
	"github.com/yezz123/mendwire/internal/triage"
)

// The page of an order asks nobody whose order it is.
const (
	orderPage  = "router.get(\"/orders/:id\", signedIn, (request, response) => {\n  response.json(findOrder(request.params.id));\n});\n"
	orderStore = "function findOrder(id) {\n  return database.get(\"SELECT * FROM orders WHERE id = ?\", id);\n}\n"
)

// explorers stands for the lead and all agents behind it.
type explorers struct {
	listed, checked, doubted int
	files                    []string // what the lead got
	err                      error    // of the second agent
}

func (e *explorers) ListEntries(_ context.Context, _ string, question triage.EntryQuestion, _ float64) (triage.EntryReply, error) {
	e.listed++
	e.files = append(e.files, question.Files...)
	reply := triage.EntryReply{CostUSD: 0.1, Model: "m", Notes: []string{"small could not be used: it is down"}}
	if slices.Contains(question.Files, "src/orders.js") {
		reply.Entries = []triage.Entry{{File: "src/orders.js", Line: 1, Text: strings.TrimSuffix(strings.Split(orderPage, "\n")[0], "\n"), Name: "GET /orders/:id", Who: "the customer who placed the order"}}
	}
	return reply, nil
}

func (*explorers) answer() triage.CodeReply {
	return triage.CodeReply{CostUSD: 0.1, Files: []string{}, Model: "m", Judgements: map[int]triage.Judgement{1: {
		Verdict: triage.Real, Reason: "Everybody who is signed in can read every order.",
		Proof: []triage.Proof{
			{File: "src/orders.js", Line: 2, Text: "response.json(findOrder(request.params.id));"},
			{File: "src/store.js", Line: 2, Text: `return database.get("SELECT * FROM orders WHERE id = ?", id);`},
		},
	}}}
}

func (e *explorers) AskAboutCode(context.Context, string, triage.CodeQuestion, float64) (triage.CodeReply, error) {
	e.checked++
	return e.answer(), nil
}

func (e *explorers) DoubtCode(context.Context, string, triage.SecondCodeQuestion, float64) (triage.CodeReply, error) {
	e.doubted++
	return e.answer(), e.err
}

func runExplorer(t *testing.T, agents *explorers, memory *Memory, change func(*config.Config)) (bundle.Repository, config.Config) {
	t.Helper()
	return runSteeredExplorer(t, agents, memory, change, nil)
}

func runSteeredExplorer(t *testing.T, agents *explorers, memory *Memory, change func(*config.Config), control *steer.Control) (bundle.Repository, config.Config) {
	t.Helper()
	var cfg config.Config
	got := runTriageWith(t, &reader{}, memory, func(c *config.Config) {
		c.Agent.Enabled, c.AccessChecks.Enabled, c.Triage.Mode = false, true, config.TriageSuggest
		if change != nil {
			change(c)
		}
	}, func(p *Pipeline) {
		cfg = p.Config
		p.Explorer = &triage.Explorer{Lead: agents, Memory: memory, Judge: &triage.Judge{Asker: agents, Doubter: agents, Models: []string{"m"}, Budget: triage.NewBudget(5), Memory: memory, Now: time.Now, Steer: control}}
		clone := p.CloneURL
		p.CloneURL = func(name string) string {
			dir := clone(name)
			gittest.Write(t, dir, "src/orders.js", orderPage)
			gittest.Write(t, dir, "src/store.js", orderStore)
			gittest.Write(t, dir, "legacy/old.js", "module.exports = {};\n")
			gittest.Commit(t, dir)
			return dir
		}
	})
	return got, cfg
}

func TestARunFindsAMissingAccessCheck(t *testing.T) {
	t.Parallel()
	agents, memory := &explorers{}, LoadMemory("")
	got, cfg := runExplorer(t, agents, memory, nil)
	found := slices.DeleteFunc(slices.Clone(got.Weaknesses.Found), func(w model.Weakness) bool { return w.Tool != scanner.Access })
	if len(found) != 1 || found[0].File != "src/orders.js" || found[0].Line != 1 || !slices.Contains(got.Weaknesses.Checked, scanner.Access) || agents.doubted != 1 {
		t.Fatalf("found %+v, checked %q", got.Weaknesses.Found, got.Weaknesses.Checked)
	}
	var text strings.Builder
	if err := Summary(&text, cfg, bundle.Bundle{Repositories: []bundle.Repository{got}}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Missing access checks:", "GET /orders/:id in [src/orders.js:1](", "the customer who placed the order", "/src/store.js#L2)"} {
		if !strings.Contains(text.String(), want) {
			t.Errorf("the summary lacks %q:\n%s", want, text.String())
		}
	}

	// Nothing changed, so the next run pays for nothing.
	again := &explorers{}
	if got, _ = runExplorer(t, again, memory, nil); again.listed+again.checked+again.doubted > 0 || len(got.Access.Mistakes()) != 1 || got.Access.CostUSD != 0 {
		t.Errorf("asked again: %+v, %+v", again, got.Access)
	}
}

func TestARunSaysWhatNobodyHasLookedAt(t *testing.T) {
	t.Parallel()
	agents := &explorers{err: errors.New("the provider is down")}
	got, cfg := runExplorer(t, agents, LoadMemory(""), nil)
	if len(got.Access.Mistakes()) > 0 || slices.Contains(got.Weaknesses.Checked, scanner.Access) || slices.ContainsFunc(got.Weaknesses.Found, func(w model.Weakness) bool { return w.Tool == scanner.Access }) {
		t.Errorf("an answer that nobody doubted counts: %+v", got.Weaknesses)
	}
	var text strings.Builder
	if err := Summary(&text, cfg, bundle.Bundle{Repositories: []bundle.Repository{got}}); err != nil || !strings.Contains(text.String(), "Nobody has finished looking at these places yet:") || !strings.Contains(text.String(), "the provider is down") {
		t.Errorf("%v\n%s", err, text.String())
	}
}

func TestTheLeadDoesNotGetWhatTheConfigurationLeavesOut(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		change func(*config.Config)
		files  []string
		places int
	}{
		"everything": {nil, []string{"legacy/old.js", "src/orders.js", "src/store.js"}, 1},
		"a folder that is left out": {func(c *config.Config) {
			c.ExcludePaths = []string{"legacy/**"}
		}, []string{"src/orders.js", "src/store.js"}, 1},
		"a place that is accepted": {func(c *config.Config) {
			c.Ignore = []config.Ignore{{ID: triage.MissingCheck, Reason: "Everybody may read orders.", Path: "src/orders.js"}}
		}, []string{"legacy/old.js", "src/orders.js", "src/store.js"}, 0},
	} {
		agents := &explorers{}
		got, _ := runExplorer(t, agents, LoadMemory(""), tt.change)
		slices.Sort(agents.files)
		if !slices.Equal(agents.files, tt.files) || len(got.Access.Mistakes()) != tt.places || agents.checked != tt.places {
			t.Errorf("%s: files %q, %+v, problems %q", name, agents.files, got.Access, got.Access.Problems)
		}
	}
}

func TestALeadPlansTheSearchForAccessChecks(t *testing.T) {
	t.Parallel()
	agents := &explorers{}
	planner := &planning{plan: func(offer plan.Offer) (plan.Reply, error) {
		if offer.AccessUSD == nil || *offer.AccessUSD != 5 {
			t.Errorf("the money for access checks is %v", offer.AccessUSD)
		}
		for _, job := range offer.Jobs {
			if job.Kind == plan.Access && (job.EachUSD != 1 || job.MostUSD != 5 || job.Waiting != 1) {
				t.Errorf("job = %+v", job)
			}
		}
		named := numbers(t, offer)
		return plan.Reply{Jobs: named("acme/web access", "acme/web questions rest"), LeftOut: named("acme/api access")}, nil
	}}
	// There is enough money for all questions, but nobody knows what the rest costs.
	result := led{uses: map[string][]string{"acme/api": {"ui-1"}, "acme/web": {"ui-2"}}, money: 5, planner: planner, adjust: func(p *Pipeline) {
		for _, repository := range p.Config.Repositories {
			dir := p.CloneURL(repository.Name)
			gittest.Write(t, dir, "src/orders.js", orderPage)
			gittest.Write(t, dir, "src/store.js", orderStore)
			gittest.Commit(t, dir)
		}
		p.Explorer = &triage.Explorer{Lead: agents, Judge: &triage.Judge{Asker: agents, Doubter: agents, Models: []string{"m"}, Budget: triage.NewBudget(5), Now: time.Now}}
	}}.run(t, &asking{})

	want := "acme/web access: lead, done\nacme/web questions rest: lead, done\nacme/api questions rest: usual, done\nacme/api access: lead, left out"
	if got := steps(result.Plan); got != want {
		t.Fatalf("the plan is\n%s\nwant\n%s", got, want)
	}
	if step := result.Plan.Steps[0]; step.LimitUSD != 1 || step.Result != "missing checks: 1" || step.CostUSD != result.Repositories[1].Access.CostUSD || step.CostUSD == 0 {
		t.Errorf("step = %+v", step)
	}
	api, web := result.Repositories[0], result.Repositories[1]
	if len(web.Access.Mistakes()) != 1 || !slices.Contains(web.Weaknesses.Checked, scanner.Access) {
		t.Errorf("web: %+v", web.Access)
	}
	if api.Access == nil || api.Access.Complete() || slices.Contains(api.Weaknesses.Checked, scanner.Access) || !strings.Contains(accessText(api), "- all of the code\n") {
		t.Errorf("nobody looked at the api, and the result has to say so: %+v", api.Access)
	}
	if text := planText(result.Plan); !strings.Contains(text, "| acme/api | missing access checks | the lead | left out |") {
		t.Errorf("the summary is\n%s", text)
	}
}

func TestTheSearchForAccessChecksNeedsOneYes(t *testing.T) {
	t.Parallel()
	agents, memory, control := &explorers{}, LoadMemory(""), asksFirst("code")
	got, _ := runSteeredExplorer(t, agents, memory, nil, control)
	want := steer.Held{Kind: steer.Access, Repository: "acme/web", MostUSD: 5, Why: steer.NeedsYes}
	if held := control.Held(); agents.listed+agents.checked > 0 || !slices.Equal(held, []steer.Held{want}) || held[0].Approval() != "access:acme/web" {
		t.Errorf("without a yes: %+v, held %+v", agents, held)
	}
	if got.Access.Complete() || slices.Contains(got.Weaknesses.Checked, scanner.Access) {
		t.Errorf("nobody looked, and the result has to say so: %+v", got.Access)
	}

	control = asksFirst("access:acme/web")
	if got, _ = runSteeredExplorer(t, agents, memory, nil, control); agents.listed != 1 || agents.checked != 1 || agents.doubted != 1 || len(got.Access.Mistakes()) != 1 || control.Held() != nil {
		t.Errorf("with a yes: %+v, %+v, held %+v", agents, got.Access, control.Held())
	}

	// What is known already costs nothing, so nobody has to say yes to it.
	control = asksFirst()
	if got, _ = runSteeredExplorer(t, agents, memory, nil, control); agents.listed != 1 || len(got.Access.Mistakes()) != 1 || !got.Access.Complete() || control.Held() != nil {
		t.Errorf("after a yes: %+v, %+v, held %+v", agents, got.Access, control.Held())
	}
}
