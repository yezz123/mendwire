package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/httpx"
	"github.com/yezz123/mendwire/internal/journal"
	"github.com/yezz123/mendwire/internal/llm"
	"github.com/yezz123/mendwire/internal/spend"
	"github.com/yezz123/mendwire/internal/triage"
	"github.com/yezz123/mendwire/skills"
)

const down = "" // a provider that answers nobody

// models returns a host with a provider for each name. They write their messages in
// turn, for $0.10 each, and fail with the key in the error when they have no more.
func models(t *testing.T, writes map[string][]string) (Host, func(name string) (asked int)) {
	t.Helper()
	var mu sync.Mutex
	asked, keys := map[string]int{}, map[string]string{}
	settings := config.Default()
	for name, messages := range writes {
		key := "sk-" + name + "-0123456789abcdef"
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			var body struct{ Model string }
			data, _ := io.ReadAll(r.Body)
			if err := json.Unmarshal(data, &body); err != nil || body.Model != "m" || r.Header.Get("Authorization") != "Bearer "+key {
				t.Errorf("%s was asked for %q with the key %q: %v", name, body.Model, r.Header.Get("Authorization"), err)
			}
			asked[name]++
			if asked[name] > len(messages) || messages[asked[name]-1] == down {
				http.Error(w, `{"error":{"message":"no account for `+key+`"}}`, http.StatusUnauthorized)
				return
			}
			fmt.Fprintf(w, `{"choices":[{"message":%s}],"usage":{"cost":0.1,"prompt_tokens":1000,"completion_tokens":10}}`, messages[asked[name]-1])
		}))
		t.Cleanup(server.Close)
		variable := strings.ToUpper(name) + "_KEY"
		keys[variable] = key
		settings.Providers = append(settings.Providers, config.Provider{Name: name, URL: server.URL, Key: variable})
	}
	settings.Triage.Model, settings.Triage.Backup = "one/m", []string{"two/m"}
	settings.Agent.Enabled, settings.Agent.Model, settings.Agent.Backup = true, "one/m", []string{"two/m"}
	host := Host{Config: settings, Runner: &fakeRunner{}, HTTP: httpx.New("test"), Getenv: func(name string) string { return keys[name] }}
	return host, func(name string) int {
		mu.Lock()
		defer mu.Unlock()
		return asked[name]
	}
}

const noAnswers = `{"answers":[]}`

func TestTheNextModelTakesOver(t *testing.T) {
	t.Parallel()
	reads := calls(listTool, in{})
	answers := []string{reads, calls(submitTool, in{"answers": []any{}})}
	for name, tt := range map[string]struct {
		one, two []string
		budget   float64
		model    string
		cost     float64
		asked    [2]int
		problem  string
	}{
		"nobody has to":            {one: answers, budget: 1, model: "one/m", cost: 0.2, asked: [2]int{2, 0}},
		"the first is down":        {one: []string{down}, two: answers, budget: 1, model: "two/m", cost: 0.2, asked: [2]int{1, 2}},
		"it fails in the middle":   {one: []string{reads, down}, two: answers, budget: 1, model: "two/m", cost: 0.3, asked: [2]int{2, 2}},
		"not enough money is left": {one: []string{reads, down}, two: answers, budget: 0.35, model: "one/m", cost: 0.1, asked: [2]int{2, 0}, problem: "no account"},
		"all are down":             {one: []string{down}, two: []string{down}, budget: 1, model: "two/m", asked: [2]int{1, 1}, problem: "before that, one/m could not be used"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			host, asked := models(t, map[string][]string{"one": tt.one, "two": tt.two})
			host.Purse = spend.NewPurse(spend.Allowance{Unlimited: true})
			reply, err := (&Reader{host}).Ask(t.Context(), project(t), question(), tt.budget)
			if problem := fmt.Sprint(err); (err == nil) != (tt.problem == "") || !strings.Contains(problem, tt.problem) && err != nil || strings.Contains(problem, "0123456789") && len(tt.two) > 0 && tt.asked[1] > 0 && strings.Contains(problem, "sk-one") {
				t.Fatalf("err = %v", err)
			}
			if reply.Model != tt.model || spend.Round(reply.CostUSD) != tt.cost || asked("one") != tt.asked[0] || asked("two") != tt.asked[1] {
				t.Errorf("%s answered for $%v, after %d and %d requests", reply.Model, reply.CostUSD, asked("one"), asked("two"))
			}
			if tookOver := tt.asked[1] > 0; tookOver != (len(reply.Notes) == 1) || tookOver && (!strings.HasPrefix(reply.Notes[0], "one/m could not be used: ") || strings.Contains(reply.Notes[0], "0123456789")) {
				t.Errorf("notes %q", reply.Notes)
			}
			// Each of them is in the costs.
			var total float64
			var by []string
			for _, job := range host.Purse.Jobs() {
				total += job.USD
				by = append(by, job.Model)
			}
			want := []string{"one/m", "two/m"}
			if tt.asked[1] == 0 {
				want = want[:1]
			}
			if spend.Round(total) != tt.cost || !slices.Equal(by, want) {
				t.Errorf("$%v for %v", total, by)
			}
		})
	}
}

// Half a change can be in the files, so nobody goes on with it.
// Otherwise nobody finds the model in the list again: no saved answer would count, and no
// other model would get a question that stays open.
func TestAnAnswerNamesItsModelAsTheConfigurationDoes(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"claude-sonnet-5-6", "anthropic/claude-sonnet-5-6", "anthropic/opus", "one/m"} {
		host, _ := models(t, map[string][]string{"one": {calls(listTool, in{}), calls(submitTool, in{"answers": []any{}})}})
		host.Runner = &fakeRunner{installed: true, output: `{"subtype":"success","structured_output":{"answers":[]},"total_cost_usd":0.1}`}
		host.Getenv = func(string) string { return "sk-one-0123456789abcdef" }
		host.Config.Triage.Model, host.Config.Triage.Backup = name, nil
		if reply, err := (&Reader{host}).Ask(t.Context(), project(t), triage.Question{}, 1); err != nil || !slices.Contains(host.Config.Triage.Models(), reply.Model) {
			t.Errorf("%s answers as %q: %v", name, reply.Model, err)
		}
	}
}

func TestNobodyTakesOverHalfAChange(t *testing.T) {
	t.Parallel()
	edit := calls(editTool, in{"path": "a.py", "old": "old()", "new": "new()"})
	for name, tt := range map[string]struct {
		one   []string
		model string
		fails bool
	}{
		"before it began":  {[]string{down}, "two/m", false},
		"after it changed": {[]string{edit, down}, "one/m", true},
	} {
		host, asked := models(t, map[string][]string{"one": tt.one, "two": {edit, says("Done.")}})
		work := task(t)
		work.Dir = project(t)
		result, err := (&Agent{host}).Run(t.Context(), work)
		if (err != nil) != tt.fails || result.Model != tt.model || (asked("two") > 0) == tt.fails {
			t.Errorf("%s: %+v, %v", name, result, err)
		}
	}
}

// One that is stopped, or that has used up the money, would not do better with
// another model.
func TestOnlyAProviderThatFailsIsReplaced(t *testing.T) {
	t.Parallel()
	for name, err := range map[string]error{
		"the money":      ErrNoMoney,
		"no answer":      triage.ErrUnfinished,
		"a wrong answer": errors.New("the answer is wrong"),
	} {
		if failedToServe(fmt.Errorf("while working: %w", err), false) {
			t.Errorf("%s: another model would take over", name)
		}
	}
	host, asked := models(t, map[string][]string{"one": {down}, "two": {says(noAnswers)}})
	ctx, stop := context.WithCancel(t.Context())
	stop()
	if _, err := (&Reader{host}).Ask(ctx, project(t), question(), 1); err == nil || asked("two") > 0 {
		t.Errorf("after the end: %v, and %d requests", err, asked("two"))
	}
}

// The second look has a model of its own, and the first ones stand in for it.
func TestTheSecondLookAsksAnotherModel(t *testing.T) {
	t.Parallel()
	answers := []string{calls(listTool, in{}), calls(submitTool, in{"answers": []any{}})}
	for name, tt := range map[string]struct {
		three []string
		model string
	}{
		"it works":   {answers, "three/m"},
		"it is down": {[]string{down}, "one/m"},
	} {
		host, _ := models(t, map[string][]string{"one": answers, "two": nil, "three": tt.three})
		host.Config.Triage.SecondLookModel = "three/m"
		reply, err := (&Reader{host}).Doubt(t.Context(), project(t), triage.SecondQuestion{Question: question()}, 1)
		if err != nil || reply.Model != tt.model {
			t.Errorf("%s: %s, %v", name, reply.Model, err)
		}
		host, _ = models(t, map[string][]string{"one": answers, "two": nil, "three": tt.three})
		host.Config.Triage.SecondLookModel = "three/m"
		if reply, err := (&Explorer{Reader{host}}).DoubtCode(t.Context(), project(t), triage.SecondCodeQuestion{}, 1); err != nil || reply.Model != tt.model {
			t.Errorf("%s, about a missing check: %s, %v", name, reply.Model, err)
		}
	}
}

func TestEveryModelHasToBeReady(t *testing.T) {
	t.Parallel()
	host, _ := models(t, map[string][]string{"one": nil, "two": nil, "three": nil})
	keys := host.Getenv
	missing := ""
	host.Getenv = func(name string) string {
		if name == missing {
			return ""
		}
		return keys(name)
	}
	reader, agent := &Reader{host}, &Agent{host}
	reader.Config.Triage.SecondLookModel = "three/m"
	for name, tt := range map[string]struct {
		look          bool
		reads, writes bool
	}{
		"":          {true, true, true},
		"ONE_KEY":   {false, false, false},
		"TWO_KEY":   {false, false, false},
		"THREE_KEY": {true, false, true},
	} {
		missing, reader.Config.Triage.SecondLook = name, tt.look
		if err := reader.Ready(); (err == nil) != tt.reads || err != nil && !strings.Contains(err.Error(), name) {
			t.Errorf("without %s, triage says %v", name, err)
		}
		if err := agent.Ready(); (err == nil) != tt.writes || err != nil && !strings.Contains(err.Error(), name) {
			t.Errorf("without %s, repairs say %v", name, err)
		}
	}
	missing, reader.Config.Triage.SecondLook = "THREE_KEY", false
	if err := reader.Ready(); err != nil {
		t.Errorf("nobody looks twice, and still: %v", err)
	}
	reader.Config.AccessChecks.Enabled = true
	if err := reader.Ready(); err == nil || !strings.Contains(err.Error(), "THREE_KEY") {
		t.Errorf("a missing check always gets a second look, and still: %v", err)
	}
}

func TestHelpersCanHaveAnotherModel(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		two    []string // what the model of the helpers writes
		models string   // who answered the lead, the helper, the second helper and the lead
		jobs   []spend.Job
	}{
		"it works": {[]string{says("a"), says("b"), says("c")}, "one two two two one one", []spend.Job{
			{Model: "one/m", USD: 0.3, Tokens: llm.Usage{Input: 3000, Output: 30}},
			{Model: "two/m", USD: 0.3, Tokens: llm.Usage{Input: 3000, Output: 30}, Helpers: true},
		}},
		"it is down": {[]string{down}, "one one one one one one", []spend.Job{
			{Model: "one/m", USD: 0.6, Tokens: llm.Usage{Input: 6000, Output: 60}},
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			host, asked := models(t, map[string][]string{"one": {says("1"), says("2"), says("3"), says("4"), says("5"), says("6")}, "two": tt.two})
			var used []string
			turn := func(p *play, agent string) error {
				one := asked("one")
				if reply := p.turn(agent); reply.Error != "" {
					return errors.New(reply.Error)
				}
				if asked("one") > one {
					used = append(used, "one")
				} else {
					used = append(used, "two")
				}
				return nil
			}
			host.Runner, host.Config.Team.Enabled, host.Config.Team.HelpersModel = crew(func(p *play) error {
				for _, agent := range []string{lead, "reader-1", "reader-1", "reader-2"} {
					if err := turn(p, agent); err != nil {
						return err
					}
				}
				p.tool(lead, listTool, in{})
				if err := errors.Join(turn(p, lead), turn(p, lead)); err != nil {
					return err
				}
				return p.done()
			}), true, "two/m"
			host.Purse = spend.NewPurse(spend.Allowance{Unlimited: true})
			folder := filepath.Join(t.TempDir(), "journal")
			book, err := journal.Open(folder, journal.Start{Command: "triage"})
			if err != nil {
				t.Fatal(err)
			}
			host.Journal = book
			reply, err := (&Reader{host}).Ask(t.Context(), project(t), question(), 5)
			if err != nil || strings.Join(used, " ") != tt.models {
				t.Fatalf("the models were %v: %v", used, err)
			}
			jobs := host.Purse.Jobs()
			var total float64
			for i := range jobs {
				total += jobs[i].USD
				jobs[i].USD = spend.Round(jobs[i].USD)
				if jobs[i].Kind != skills.Triage || jobs[i].Subject != question().Package {
					t.Errorf("the part %+v is not from this job", jobs[i])
				}
				jobs[i].Kind, jobs[i].Subject, jobs[i].Repository = "", "", ""
			}
			if err := book.Close(0, nil); err != nil {
				t.Fatal(err)
			}
			runs, err := (&journal.Reader{Folder: folder}).Runs(time.Now())
			if err != nil || len(runs) != 1 || len(runs[0].Works) != 1 {
				t.Fatalf("the journal has %+v, %v", runs, err)
			}
			for _, agent := range runs[0].Works[0].Agents {
				if want := map[bool]string{true: "two/m"}[agent.Name != lead && len(tt.jobs) > 1]; agent.Model != want {
					t.Errorf("in the journal, %s has the model %q, want %q", agent.Name, agent.Model, want)
				}
			}
			if !slices.Equal(jobs, tt.jobs) || spend.Round(total) != spend.Round(reply.CostUSD) {
				t.Errorf("jobs = %+v, and the job cost $%v", jobs, reply.CostUSD)
			}
		})
	}
}
