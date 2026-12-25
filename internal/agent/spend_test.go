package agent

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/httpx"
	"github.com/yezz123/mendwire/internal/llm"
	"github.com/yezz123/mendwire/internal/spend"
	"github.com/yezz123/mendwire/skills"
)

func TestEveryJobSaysWhatItCost(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		usage  string
		prices []config.Price
		want   spend.Job
	}{
		"the provider names the cost": {
			`{"cost":0.1,"prompt_tokens":1000,"prompt_tokens_details":{"cached_tokens":400},"completion_tokens":50}`, nil,
			spend.Job{USD: 0.2, Tokens: llm.Usage{Input: 2000, Cached: 800, Output: 100}},
		},
		"the configuration has a price": {
			`{"prompt_tokens":100000,"completion_tokens":10000}`,
			[]config.Price{{Model: "m", Input: 1, Output: 5}},
			spend.Job{USD: 0.3, Tokens: llm.Usage{Input: 200_000, Output: 20_000}},
		},
		"the model is free": {
			`{"prompt_tokens":100000,"completion_tokens":10000}`,
			[]config.Price{{Model: "m"}},
			spend.Job{Tokens: llm.Usage{Input: 200_000, Output: 20_000}},
		},
		"a gateway reports nothing for a key of the user": {
			`{"cost":0,"prompt_tokens":1000,"completion_tokens":50}`, nil,
			spend.Job{Unknown: true, Tokens: llm.Usage{Input: 2000, Output: 100}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			asked := 0
			messages := []string{calls(editTool, in{"path": "a.py", "old": "old()", "new": "new()"}), says("Done.")}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				asked++
				fmt.Fprintf(w, `{"choices":[{"message":%s}],"usage":%s}`, messages[min(asked, len(messages))-1], test.usage)
			}))
			defer server.Close()
			settings := config.Default()
			settings.Providers = []config.Provider{{Name: "test", URL: server.URL, Prices: test.prices}}
			settings.Agent.Enabled, settings.Agent.Model = true, "test/m"
			purse := spend.NewPurse(spend.Allowance{Unlimited: true})
			work := task(t)
			work.Dir, work.Repository = project(t), "acme/web"
			host := Host{Config: settings, Runner: &fakeRunner{}, HTTP: httpx.New("test"), Getenv: func(string) string { return "" }, Purse: purse}
			if _, err := (&Agent{host}).Run(t.Context(), work); err != nil {
				t.Fatal(err)
			}
			want := test.want
			want.Repository, want.Kind, want.Subject, want.Model = "acme/web", skills.Repair, "next", "test/m"
			got := purse.Jobs()
			for i := range got {
				got[i].USD = spend.Round(got[i].USD)
			}
			if !slices.Equal(got, []spend.Job{want}) {
				t.Errorf("jobs = %+v\nwant %+v", got, want)
			}
		})
	}
}

func TestClaudeCodeSaysWhatItCost(t *testing.T) {
	t.Parallel()
	runner := &fakeRunner{installed: true, output: `{"subtype":"success","result":"Done.","total_cost_usd":0.25,"num_turns":3,
		"modelUsage":{"claude-sonnet-5-6":{"inputTokens":10,"cacheReadInputTokens":900,"cacheCreationInputTokens":90,"outputTokens":40}}}`}
	work := host(runner, "sk")
	work.Purse = spend.NewPurse(spend.Allowance{USD: 2.5, Usual: 2.5})
	if _, err := (&Agent{work}).Run(t.Context(), task(t)); err != nil {
		t.Fatal(err)
	}
	want := spend.Job{Kind: skills.Repair, Subject: "next", Model: work.Config.Agent.Model, USD: 0.25, Tokens: llm.Usage{Input: 1000, Cached: 900, Output: 40}}
	if got := work.Purse.Jobs(); !slices.Equal(got, []spend.Job{want}) {
		t.Errorf("jobs = %+v\nwant %+v", got, want)
	}
	if !work.Purse.Has(2.25, false) || work.Purse.Has(2.26, false) {
		t.Error("the purse did not get back what the job left")
	}
}

// A model that never answered cost nothing, and that is no unknown price.
func TestAProviderThatIsDownCostsNothing(t *testing.T) {
	t.Parallel()
	host, _ := provider(t, says("Hello"))
	host.Config.Providers[0].URL = "http://127.0.0.1:1"
	host.Purse = spend.NewPurse(spend.Allowance{USD: 5, Usual: 5})
	work := task(t)
	if _, err := (&Agent{host}).Run(t.Context(), work); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("err = %v", err)
	}
	if jobs := host.Purse.Jobs(); len(jobs) != 1 || jobs[0].Unknown || jobs[0].USD != 0 || !jobs[0].Failed || !host.Purse.Has(5, false) {
		t.Errorf("jobs = %+v", jobs)
	}
}

func TestAnAgentOnlyStartsWithAllItMayCost(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		allowance spend.Allowance
		urgent    bool
		starts    bool
	}{
		"enough":                    {spend.Allowance{USD: 2, Usual: 2}, false, true},
		"a little less":             {spend.Allowance{USD: 1.99, Usual: 1.99}, true, false},
		"only for urgent ones":      {spend.Allowance{USD: 2, Usual: 0}, false, false},
		"and this one is":           {spend.Allowance{USD: 2, Usual: 0}, true, true},
		"nobody knows what is left": {spend.Allowance{Missing: true}, true, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			runner := &fakeRunner{installed: true, output: `{"subtype":"success","result":"Done.","total_cost_usd":0.25}`}
			agent := &Agent{host(runner, "sk")}
			agent.Purse = spend.NewPurse(test.allowance)
			work := task(t)
			work.Urgent = test.urgent
			_, err := agent.Run(t.Context(), work)
			if started := runner.got.Name != ""; started != test.starts {
				t.Errorf("started = %v", started)
			}
			if refused := errors.Is(err, ErrNoMoney) && errors.Is(err, ErrUnavailable); refused == test.starts {
				t.Errorf("err = %v", err)
			}
		})
	}
}
