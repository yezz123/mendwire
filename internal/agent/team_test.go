package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/llm"
	"github.com/yezz123/mendwire/internal/memory"
	"github.com/yezz123/mendwire/internal/parallel"
	"github.com/yezz123/mendwire/internal/triage"
	"github.com/yezz123/mendwire/skills"
)

// crew plays the program mendwire-team.
type crew func(p *play) error

// play is the program's side of the conversation with Mendwire.
type play struct {
	command execx.Command
	start   teamStart

	mu      sync.Mutex
	encoder *json.Encoder
	last    int
	waiting map[int]chan teamReply
}

func (crew) Available(name string) bool { return name == teamProgram }

func (c crew) Run(ctx context.Context, command execx.Command) (string, error) {
	p := &play{command: command, encoder: json.NewEncoder(command.Stdout), waiting: map[int]chan teamReply{}}
	decoder := json.NewDecoder(command.Input)
	if err := decoder.Decode(&p.start); err != nil {
		return "", err
	}
	go func() {
		for {
			var reply teamReply
			err := decoder.Decode(&reply)
			p.mu.Lock()
			if err != nil { // Mendwire stopped the program
				for _, answer := range p.waiting {
					answer <- teamReply{Error: "stopped"}
				}
				p.waiting = nil
				p.mu.Unlock()
				return
			}
			p.waiting[reply.ID] <- reply
			delete(p.waiting, reply.ID)
			p.mu.Unlock()
		}
	}()
	ended := make(chan error, 1)
	go func() { ended <- c(p) }()
	select {
	case err := <-ended:
		return "it broke down\n", err
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

func (p *play) ask(request teamRequest) teamReply {
	p.mu.Lock()
	if p.waiting == nil {
		p.mu.Unlock()
		return teamReply{Error: "stopped"}
	}
	p.last++
	request.ID = p.last
	answer := make(chan teamReply, 1)
	p.waiting[request.ID] = answer
	_ = p.encoder.Encode(request)
	p.mu.Unlock()
	return <-answer
}

// turn asks the model for an agent's next turn.
func (p *play) turn(agent string, messages ...llm.Message) teamReply {
	return p.ask(teamRequest{Type: "model", Agent: agent, Messages: append([]llm.Message{llm.User("go")}, messages...), Tools: p.start.Tools})
}

func (p *play) tool(agent, name string, input any) teamReply {
	arguments, _ := json.Marshal(input)
	return p.ask(teamRequest{Type: "tool", Agent: agent, Name: name, Arguments: string(arguments)})
}

// submit hands in an answer that Mendwire can read.
func (p *play) submit() teamReply {
	return p.ask(teamRequest{Type: "finish", Arguments: `{"answers":[]}`})
}

// look lets the lead read a file, so that Mendwire takes its answer.
func (p *play) look() {
	p.turn(lead)
	p.tool(lead, listTool, in{})
	p.turn(lead)
}

// done hands in the answer, and says when Mendwire does not take it.
func (p *play) done() error {
	if reply := p.submit(); reply.Error != "" {
		return errors.New(reply.Error)
	}
	return nil
}

func (p *play) remember(fact memory.Fact) teamReply {
	return p.ask(teamRequest{Type: "remember", Kind: fact.Kind, Text: fact.Text, File: fact.File, Line: fact.Line, Quote: fact.Quote})
}

// team returns a host whose program is played, and what the provider was asked.
func teamHost(t *testing.T, program crew) (Host, *[]string) {
	t.Helper()
	host, bodies := provider(t, says("ok"))
	host.Runner, host.Memory, host.Config.Team.Enabled = program, filepath.Join(t.TempDir(), "memory"), true
	return host, bodies
}

func TestATeamAnswers(t *testing.T) {
	t.Parallel()
	dir := project(t)
	var command execx.Command
	var start teamStart
	var early, read string
	host, bodies := teamHost(t, func(p *play) error {
		command, start = p.command, p.start
		p.turn(lead)
		p.turn("investigate-1")
		read = p.tool("investigate-1", readTool, in{"path": "a.py"}).Output
		early = p.submit().Error
		p.turn(lead, llm.User("the helper's report"))
		return p.done()
	})
	reader := &Reader{host}
	if err := reader.Ready(); err != nil {
		t.Fatal(err)
	}
	asked := question()
	asked.Repository = "acme/web"
	reply, err := reader.Ask(t.Context(), dir, asked, 5)
	if err != nil || reply.Answers == nil || reply.CostUSD < 0.29 || reply.CostUSD > 0.31 || len(*bodies) != 3 {
		t.Fatalf("%+v after %d requests, %v", reply, len(*bodies), err)
	}
	if read != "1\told()\n" || early != notLooked {
		t.Errorf("read %q, then %q", read, early)
	}
	if start.Version != 6 || start.Graph != dir || len(start.Changes) > 0 ||
		start.Helpers != 0 || start.Depth != 0 || start.Submit.Name != submitTool || names(start.Tools) != "list_files, read_file, read_guide, search_files" ||
		!strings.HasPrefix(start.Skill, "# Triage a vulnerability") || !strings.HasPrefix(start.Task, "# The task\n") {
		t.Errorf("the program got %+v", start)
	}
	if command.Dir != start.Scratch || strings.HasPrefix(command.Dir, dir) || len(command.Env) > 0 || len(command.Args) > 0 {
		t.Errorf("the program runs as %+v", command)
	}
	if _, err := os.Stat(start.Scratch); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the scratch folder is still there: %v", err)
	}
	if line, _ := json.Marshal(start); strings.Contains(string(line), "sk-own") {
		t.Error("the program got the key")
	}
}

func TestATeamChangesCode(t *testing.T) {
	t.Parallel()
	dir := project(t)
	var empty string
	var changing []string
	host, _ := teamHost(t, func(p *play) error {
		changing = p.start.Changes
		p.turn(lead)
		p.turn("fix-1")
		p.tool("fix-1", editTool, in{"path": "a.py", "old": "old()", "new": "new()"})
		p.turn(lead)
		empty = p.ask(teamRequest{Type: "finish"}).Error
		p.ask(teamRequest{Type: "finish", Text: " I replaced old(). Token: " + token})
		return errors.New("exit status 1") // the answer still counts
	})
	host.Config.Team.Memory, host.Config.Team.Graph = false, false
	work := task(t)
	work.Dir = dir
	done, err := (&Agent{host}).Run(t.Context(), work)
	if err != nil || done.Summary != "I replaced old(). Token: [removed]" || !strings.HasPrefix(empty, "Your last message was empty") || !slices.Equal(changing, []string{editTool, writeTool}) {
		t.Fatalf("%+v, %q, %q, %v", done, empty, changing, err)
	}
	if data, _ := os.ReadFile(filepath.Join(dir, "a.py")); string(data) != "new()\n" {
		t.Errorf("a.py = %q", data)
	}
}

func TestATeamStops(t *testing.T) {
	t.Parallel()
	circle := func(p *play) error {
		for p.turn(lead).Error == "" {
			p.tool(lead, listTool, in{})
		}
		return nil
	}
	for name, tt := range map[string]struct {
		program crew
		budget  float64
		timeout time.Duration
		want    string
		cost    float64
		kind    error
	}{
		"at the cost limit":       {circle, 0.45, 0, "it reached its cost limit of $0.45", 0.5, triage.ErrUnfinished},
		"when it goes in circles": {circle, 1000, 0, "it went on after it was told to finish", 0.1 * maxTurns, triage.ErrUnfinished},
		"when it only guesses": {func(p *play) error {
			p.turn(lead)
			for p.submit().Error == notLooked {
				continue
			}
			return nil
		}, 1000, 0, "no usable answer after 3 tries", 0.1, triage.ErrUnfinished},
		"when time is up": {func(*play) error {
			select {} // for ever
		}, 1000, time.Millisecond, "it ran out of time after 1ms", 0, triage.ErrUnfinished},
		"when it cannot start": {func(*play) error { return errors.New("exit status 1") }, 1, 0, "exit status 1: it broke down", 0, ErrUnavailable},
		"when it breaks down":  {func(p *play) error { p.turn(lead); return errors.New("exit status 1") }, 1, 0, "exit status 1: it broke down", 0.1, triage.ErrUnfinished},
		"when it just ends":    {func(p *play) error { p.turn(lead); return nil }, 1, 0, "ended before the work was done", 0.1, triage.ErrUnfinished},
		"when it makes no sense": {func(p *play) error {
			_, _ = io.WriteString(p.command.Stdout, "hello\n")
			select {} // for ever
		}, 1, 0, "something that is no request", 0, ErrUnavailable},
	} {
		host, bodies := teamHost(t, tt.program)
		host.Config.Triage.Timeout = tt.timeout
		reply, err := (&Reader{host}).Ask(t.Context(), project(t), question(), tt.budget)
		if !errors.Is(err, tt.kind) || !strings.Contains(err.Error(), tt.want) || reply.Answers != nil {
			t.Errorf("%s: %v", name, err)
		}
		if reply.CostUSD < tt.cost-0.001 || reply.CostUSD > tt.cost+0.001 {
			t.Errorf("%s: it cost $%v, not $%v", name, reply.CostUSD, tt.cost)
		}
		if len(*bodies) > 3 && !strings.Contains((*bodies)[len(*bodies)-1], "almost reached the limit") {
			t.Errorf("%s: no warning", name)
		}
	}
}

// broken is a runner that crashes.
type broken struct{ crew }

func (broken) Run(context.Context, execx.Command) (string, error) { panic("nobody thought of this") }

// A crash in a goroutine would end the whole program, and with it the work on the
// other projects. It has to reach the caller, who catches it.
func TestACrashInATeamReachesTheCaller(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		program crew
		accept  func(json.RawMessage) error
		broken  bool
	}{
		"while it answers a request": {
			program: func(p *play) error {
				p.look()
				go p.turn("reader-1") // others are still at work
				p.submit()
				select {} // for ever, because it hears nothing more
			},
			accept: func(json.RawMessage) error { panic("nobody thought of this") },
		},
		"while it starts the program": {broken: true},
	} {
		host, _ := teamHost(t, tt.program)
		if tt.broken {
			host.Runner = broken{}
		}
		var caught any
		func() {
			defer func() { caught = recover() }()
			_, err := host.do(t.Context(), job{
				models: host.Config.Triage.Models(), dir: project(t), skill: skills.Triage, data: question(), budgetUSD: 5, schema: `{"type":"object"}`, accept: tt.accept,
			})
			t.Errorf("%s: no crash, but %v", name, err)
		}()
		crash, ok := caught.(parallel.Crash)
		if !ok || crash.Value != "nobody thought of this" || !strings.Contains(crash.Stack, "team_test.go") {
			t.Errorf("%s: the caller caught %v", name, caught)
		}
	}
}

// All agents share the money, and helpers have to leave some for the lead.
func TestHelpersLeaveMoneyForTheLead(t *testing.T) {
	t.Parallel()
	var problem string
	turns := 0
	host, _ := teamHost(t, func(p *play) error {
		p.turn(lead)
		for ; problem == ""; turns++ {
			problem = p.turn("fix-1").Error
			p.tool("fix-1", listTool, in{})
		}
		if reply := p.turn(lead); reply.Error != "" {
			return errors.New(reply.Error)
		}
		p.submit()
		return nil
	})
	reply, err := (&Reader{host}).Ask(t.Context(), project(t), question(), 1.05)
	if err != nil || !strings.Contains(problem, "cost limit of $0.84") || turns != 9 || reply.CostUSD > 1.01 {
		t.Errorf("$%v after %d turns of the helper, %q, %v", reply.CostUSD, turns, problem, err)
	}
}

// A lead waits for the agents that it created. Without this, many of them could
// use up the time, and nobody would hand in an answer.
func TestHelpersLeaveTimeForTheLead(t *testing.T) {
	t.Parallel()
	host, bodies := provider(t, says("ok"))
	model, err := host.Config.FindModel(host.Config.Triage.Model)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		agent string
		spent time.Duration
		want  string
	}{
		{"reader-1", 7 * time.Minute, ""},
		{"reader-1", 9 * time.Minute, "out of time after 8m0s"},
		{lead, 9 * time.Minute, ""},
	} {
		before := len(*bodies)
		team := newTeam(voice{host.client(model), model}, job{budgetUSD: 5}, nil, 3, func(error) {})
		team.started, team.timeout = time.Now().Add(-tt.spent), 10*time.Minute
		got := team.answer(t.Context(), teamRequest{Type: "model", Agent: tt.agent, Messages: []llm.Message{llm.User("go")}}).Error
		if (got == "") != (tt.want == "") || !strings.Contains(got, tt.want) || (len(*bodies) > before) != (tt.want == "") {
			t.Errorf("%s after %s: %q, and %d requests", tt.agent, tt.spent, got, len(*bodies)-before)
		}
	}
}

func TestRequestsRunSideBySide(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		parallel int
		budget   float64
		want     int32
	}{
		"as many as allowed":           {3, 100, 3},
		"one":                          {1, 100, 1},
		"only what there is money for": {3, 0.45, 2}, // helpers get $0.36, and the lead spent $0.10
	} {
		var asked, running, most atomic.Int32
		// On a busy computer, requests arrive one after the other. So the model waits
		// for as many as there should be, and only a mistake lets it wait for so long.
		together, enough := context.WithTimeout(t.Context(), time.Minute)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			now := running.Add(1)
			for seen := most.Load(); now > seen && !most.CompareAndSwap(seen, now); seen = most.Load() {
				continue
			}
			if now >= tt.want {
				enough()
			}
			if asked.Add(1) > 1 { // the lead begins alone
				<-together.Done()
			}
			time.Sleep(50 * time.Millisecond) // for one too many
			running.Add(-1)
			fmt.Fprintf(w, `{"choices":[{"message":%s}],"usage":{"cost":0.1}}`, says("ok"))
		}))
		host, _ := teamHost(t, func(p *play) error {
			p.turn(lead)
			p.tool(lead, listTool, in{})
			var helpers sync.WaitGroup
			for i := range 6 {
				helpers.Go(func() { p.turn(fmt.Sprintf("judge-%d", i)) })
			}
			helpers.Wait()
			p.turn(lead)
			p.submit()
			return nil
		})
		host.Config.Providers[0].URL, host.Config.Team.Parallel = server.URL, tt.parallel
		reply, err := (&Reader{host}).Ask(t.Context(), project(t), question(), tt.budget)
		if err != nil || most.Load() != tt.want || reply.CostUSD > tt.budget+0.1 {
			t.Errorf("%s: %d at once for $%v, %v", name, most.Load(), reply.CostUSD, err)
		}
		enough()
		server.Close()
	}
}

// Nobody knows what a request cost that nobody waited for.
func TestATeamThatBreaksDownMidwayCostsTheWholeLimit(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		prices []config.Price
		want   float64
	}{
		"in general":    {nil, 0.75},
		"with no costs": {[]config.Price{{Model: "m"}}, 0},
	} {
		asked := make(chan struct{})
		server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			close(asked)
			<-r.Context().Done()
		}))
		host, _ := teamHost(t, func(p *play) error {
			go p.turn(lead)
			<-asked
			return errors.New("exit status 1")
		})
		host.Config.Providers[0].URL, host.Config.Providers[0].Prices = server.URL, tt.prices
		reply, err := (&Reader{host}).Ask(t.Context(), project(t), question(), 0.75)
		if !errors.Is(err, triage.ErrUnfinished) || !errors.Is(err, triage.ErrBroken) || reply.CostUSD != tt.want {
			t.Errorf("%s: $%v, %v", name, reply.CostUSD, err)
		}
		server.Close()
	}
}

// What a model cannot do for the lead ends the work, and a helper's problem is
// only one more thing that the lead has to know.
func TestAFailedRequestOfATeam(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		agent string
		kind  error
	}{"of the lead": {lead, ErrUnavailable}, "of a helper": {"judge-1", nil}} {
		first := true
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			if first {
				first = false
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			fmt.Fprintf(w, `{"choices":[{"message":%s}],"usage":{"cost":0.1}}`, says("ok"))
		}))
		var problem string
		host, _ := teamHost(t, func(p *play) error {
			problem = p.turn(tt.agent).Error
			p.turn(lead)
			p.tool(lead, listTool, in{})
			p.turn(lead)
			p.submit()
			return nil
		})
		host.Config.Providers[0].URL = server.URL
		_, err := (&Reader{host}).Ask(t.Context(), project(t), question(), 1)
		if tt.kind == nil && (err != nil || !strings.Contains(problem, "400")) || !errors.Is(err, tt.kind) {
			t.Errorf("%s: %v, and the agent hears %q", name, err, problem)
		}
		server.Close()
	}
}

func TestOutputsOfATeam(t *testing.T) {
	t.Parallel()
	dir := project(t)
	if err := os.WriteFile(filepath.Join(dir, "large.py"), []byte(strings.Repeat(strings.Repeat("x", 99)+"\n", 1000)), 0o600); err != nil {
		t.Fatal(err)
	}
	var got []string
	host, _ := teamHost(t, func(p *play) error {
		pass := func(agent, text string) string {
			return p.ask(teamRequest{Type: "output", Agent: agent, Text: text}).Output
		}
		got = append(got, pass(lead, "too early"))
		p.turn(lead)
		got = append(got, pass(lead, "the key is "+token), pass(lead, strings.Repeat("y", maxOutput+1)))
		p.turn(lead)
		got = append(got, p.submit().Error) // the report of a helper that read nothing
		for range 4 {
			p.tool(lead, readTool, in{"path": "large.py"})
		}
		got = append(got, p.tool(lead, readTool, in{"path": "a.py"}).Output, pass(lead, "a report"), p.ask(teamRequest{Type: "shell"}).Error)
		p.turn(lead)
		got = append(got, p.tool(lead, readTool, in{"path": "a.py"}).Output, p.tool(lead, writeTool, in{"path": "b.py", "content": "x"}).Output)
		p.submit()
		return nil
	})
	if _, err := (&Reader{host}).Ask(t.Context(), dir, question(), 5); err != nil {
		t.Fatal(err)
	}
	want := []string{
		noRoom, "the key is [removed]", strings.Repeat("y", maxOutput) + "\n[the rest was left out]", notLooked,
		noRoom, noRoom, `there is no request of the type "shell"`, "1\told()\n", failed + `there is no tool "write_file"`,
	}
	if !slices.Equal(got, want) {
		t.Errorf("got %.60q, want %.60q", got, want)
	}
}

func TestWhatATeamNeeds(t *testing.T) {
	t.Parallel()
	host, _ := teamHost(t, nil)
	for name, want := range map[string]string{"test/m": "", config.Default().Triage.Model: "which works alone"} {
		host.Config.Triage.Model = name
		if err := (&Reader{host}).Ready(); (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	host.Config.Triage.Model, host.Runner = "test/m", &fakeRunner{}
	if err := (&Reader{host}).Ready(); err == nil || !strings.Contains(err.Error(), "its program mendwire-team is not installed") {
		t.Errorf("without the program: %v", err)
	}
}

// complaining is a crew whose program writes more to standard error.
type complaining struct {
	crew
	said string
}

func (c complaining) Run(ctx context.Context, command execx.Command) (string, error) {
	messages, err := c.crew.Run(ctx, command)
	return c.said + messages, err
}

func TestTheTraceSeesTheTeam(t *testing.T) {
	t.Parallel()
	host, _ := teamHost(t, func(p *play) error {
		p.ask(teamRequest{Type: "model", Agent: lead, Messages: []llm.Message{llm.System("You lead."), llm.User(p.start.Task)}, Tools: p.start.Tools})
		p.ask(teamRequest{Type: "output", Agent: lead, Tool: "graph_callers", Text: "old() <- a.py:1"})
		p.ask(teamRequest{Type: "output", Agent: lead, Tool: "graph_path", Text: "error: no such symbol"})
		p.ask(teamRequest{Type: "output", Agent: lead, Tool: "create_agent", Text: "error: not a graph"})
		p.turn("investigate-1")
		p.tool(lead, readTool, in{"path": "a.py"})
		p.turn(lead)
		p.remember(saying(" uses\nold() "))
		p.remember(saying("the key is " + token))
		return p.done()
	})
	host.Runner = complaining{host.Runner.(crew), "memory: the folder is full\nsomething else\nmemory: it is read only\n"}
	host.Trace = &Trace{}
	if _, err := (&Reader{host}).Ask(t.Context(), project(t), question(), 5); err != nil {
		t.Fatal(err)
	}
	runs := host.Trace.Runs()
	if len(runs) != 1 {
		t.Fatalf("%d runs", len(runs))
	}
	run := runs[0]
	if run.LeadTurns != 2 || run.GraphMaps != 1 || run.GraphFailures != 1 || !strings.Contains(run.FirstPrompt, "starlette") || !strings.Contains(run.FirstPrompt, "You lead.") {
		t.Errorf("%+v", run)
	}
	if want := []string{"uses old()", "the key is [removed]"}; !slices.Equal(run.Kept, want) {
		t.Errorf("kept %q", run.Kept)
	}
	if want := []string{"memory: the folder is full", "memory: it is read only"}; !slices.Equal(run.MemoryErrors, want) {
		t.Errorf("memory errors %q", run.MemoryErrors)
	}
}
