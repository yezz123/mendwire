package agent

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/httpx"
	"github.com/yezz123/mendwire/internal/llm"
	"github.com/yezz123/mendwire/internal/traces"
	"github.com/yezz123/mendwire/internal/traces/tracestest"
)

// watched returns a context whose work on acme/web a person can see, and a function
// that ends the command.
func watched(t *testing.T) (context.Context, *tracestest.Service, func()) {
	t.Helper()
	service := tracestest.Start(t)
	sender, err := traces.Open(service.Getenv("acme/web"), httpx.New("test"), "")
	if err != nil {
		t.Fatal(err)
	}
	return traces.With(t.Context(), sender), service, func() {
		if _, err := sender.Close(); err != nil {
			t.Error(err)
		}
	}
}

// step returns the only step with a name.
func step(t *testing.T, service *tracestest.Service, name string) tracestest.Span {
	t.Helper()
	var found []tracestest.Span
	for _, span := range service.Spans() {
		if span.Name == name {
			found = append(found, span)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%d steps are called %q in\n%s", len(found), name, service.Tree())
	}
	return found[0]
}

// inside checks that no step lasts longer than the one above it, and returns all by
// their IDs.
func inside(t *testing.T, service *tracestest.Service) map[string]tracestest.Span {
	t.Helper()
	spans := map[string]tracestest.Span{}
	for _, span := range service.Spans() {
		spans[span.ID] = span
	}
	for _, span := range spans {
		if above := spans[span.Parent]; above.ID != "" && (span.Start < above.Start || span.End > above.End) {
			t.Errorf("%s does not lie inside %s", span.Name, above.Name)
		}
	}
	return spans
}

func holds(t *testing.T, span tracestest.Span, values map[string]string) {
	t.Helper()
	for name, want := range values {
		if got, _ := span.Values[name].(string); !strings.Contains(got, want) {
			t.Errorf("%s: %s should hold %q, but is %v", span.Name, name, want, span.Values[name])
		}
	}
}

func TestAPersonSeesOneAgentWork(t *testing.T) {
	t.Parallel()
	ctx, service, end := watched(t)
	thinks := strings.Replace(calls(searchTool, in{"text": "old"}), `{`, `{"reasoning_content":"I need its callers.","content":"I search first.",`, 1)
	host, _ := provider(t,
		calls(submitTool, in{"answers": []in{}}), thinks, both(calls(readTool, in{"path": "gone.py"}), calls("shell", in{"text": "x\n" + token})),
		calls(submitTool, in{"answers": "none"}), calls(submitTool, in{"answers": []in{{"vulnerability": "CVE-1", "answer": "affected", "reason": "It is used."}}}),
	)
	asked := question()
	asked.Repository, asked.Package = "acme/web", "next"
	if _, err := (&Reader{host}).Ask(ctx, project(t), asked, 5); err != nil {
		t.Fatal(err)
	}
	end()
	want := `triage-vulnerability: next
  lead
    lead: turn 1
    submit_answer ! the answer was not accepted: nothing was read yet
    lead: turn 2
    search_files
    lead: turn 3
    read_file ! `
	if !strings.HasPrefix(service.Tree(), want) {
		t.Errorf("the service shows\n%s", service.Tree())
	}
	inside(t, service)
	root := step(t, service, "triage-vulnerability: next")
	holds(t, root, map[string]string{traces.Given: `"Package":"next"`, traces.CameOut: `"reason":"It is used."`, "langsmith.metadata.runs": "agent", "langsmith.metadata.model": "test/m"})
	if cost, _ := root.Values["langsmith.metadata.cost_usd"].(float64); cost < 0.49 || cost > 0.51 || root.Failed {
		t.Errorf("%+v", root)
	}
	holds(t, step(t, service, "lead"), map[string]string{traces.Given: "# The task"})
	holds(t, step(t, service, "lead: turn 1"), map[string]string{traces.Read: `"role":"system"`, traces.ModelName: "m"})
	second := step(t, service, "lead: turn 2")
	holds(t, second, map[string]string{
		traces.Read:  "You have not looked at the project yet.",
		traces.Wrote: `{"content":"I need its callers.","type":"reasoning"},{"content":"I search first.","type":"text"},{"arguments":{"text":"old"},"id":"1","name":"search_files","type":"tool_call"}`,
	})
	if read, _ := second.Values[traces.Read].(string); strings.Contains(read, `"system"`) {
		t.Errorf("a turn holds the whole conversation again: %s", read)
	}
	holds(t, step(t, service, "search_files"), map[string]string{traces.Given: `{"text":"old"}`, traces.CameOut: "a.py"})
	holds(t, step(t, service, "shell"), map[string]string{traces.Given: `x\n[removed]`, traces.CameOut: "there is no tool"})
	for _, span := range service.Spans() {
		if strings.Contains(strings.Join([]string{span.Name, span.Problem}, " "), "not finished") {
			t.Errorf("%s was still open", span.Name)
		}
	}
}

// The next lines play the program. They say who gave the work, as the real one does.
func TestAPersonSeesWhyAnAgentStopped(t *testing.T) {
	t.Parallel()
	ctx, service, end := watched(t)
	host, _ := provider(t, calls("create_agent", in{"name": "reader"}), says("I am not done."))
	host.Config.Team.Enabled, host.Runner = true, crew(func(p *play) error {
		p.ask(teamRequest{Type: "model", Agent: lead, Messages: []llm.Message{llm.User("the task")}, Tools: p.start.Tools})
		for range 3 { // the third one has no money left
			p.ask(teamRequest{Type: "model", Agent: "reader-1", From: origin{lead, "0.0"}, Messages: []llm.Message{llm.User("look at a.py")}, Tools: p.start.Tools})
		}
		p.ask(teamRequest{Type: "output", Agent: lead, Call: "7.7", Text: "a call that does not exist"})
		p.ask(teamRequest{Type: "output", Agent: "nobody", Call: "0.0", Text: "an agent that does not exist"})
		return nil // it breaks down
	})
	asked := question()
	asked.Repository = "acme/web"
	if _, err := (&Reader{host}).Ask(ctx, project(t), asked, 0.35); err == nil {
		t.Fatal("the work did not fail")
	}
	end()
	tree := service.Tree()
	for _, want := range []string{
		"\n    create_agent ! ", "\n      reader-1 ! the agent did not finish: it reached its cost limit of $0.28\n", "\n        reader-1: turn 2\n",
	} {
		if !strings.Contains(tree, want) {
			t.Errorf("%q is missing in\n%s", want, tree)
		}
	}
	if root := service.Spans()[0]; !root.Failed || !strings.Contains(root.Problem, "ended before the work was done") {
		t.Errorf("%+v", root)
	}
	holds(t, step(t, service, "reader-1"), map[string]string{traces.Given: "look at a.py", traces.CameOut: "I am not done."})
}

func TestNobodySeesOtherWork(t *testing.T) {
	t.Parallel()
	ctx, service, end := watched(t)
	for _, name := range []string{"", "acme/api"} { // "" is a folder that nobody named
		host, _ := provider(t, calls(searchTool, in{"text": "old"}), calls(submitTool, in{"answers": []in{}}))
		asked := question()
		asked.Repository = name
		if _, err := (&Reader{host}).Ask(ctx, project(t), asked, 5); err != nil {
			t.Fatal(err)
		}
	}
	end()
	if service.Requests() > 0 {
		t.Errorf("the service got\n%s", service.Tree())
	}
}

func TestTheProgramShowsItsSteps(t *testing.T) {
	t.Parallel()
	ctx, service, end := watched(t)
	host, actors := programHost(t)
	again := calls("ask_agent", in{"name": "investigate-1", "request": "Is that the only place?"})
	actors.scripts = map[string][]string{
		asLead: {
			both(creates("investigate", "Who calls old()?"), creates("judge", "Nothing calls old().")),
			calls("create_agent", in{"name": "nameless"}), // the program answers this one itself
			again,
			both(calls(readTool, in{"path": "a.py"}), remembers(called)),
			calls(submitTool, in{"answers": []in{{"vulnerability": "CVE-1", "answer": "affected", "reason": "It is used."}}}),
		},
		asInvestigate: {calls(searchTool, in{"text": "old"}), says("a.py:1 calls it."), says("Yes.")},
		asJudge:       {creates("judge", "List the files."), calls(listTool, in{}), says("Only a.py."), says("It does not hold.")},
	}
	asked := question()
	asked.Repository, asked.Package = "acme/web", "next"
	if _, err := (&Reader{host}).Ask(ctx, project(t), asked, 5); err != nil {
		t.Fatal(err)
	}
	end()
	want := `triage-vulnerability: next
  lead
    lead: turn 1
    create_agent
      investigate-1
        investigate-1: turn 1
        search_files
        investigate-1: turn 2
    create_agent
      judge-2
        judge-2: turn 1
        create_agent
          judge-3
            judge-3: turn 1
            list_files
            judge-3: turn 2
        judge-2: turn 2
    lead: turn 2
    create_agent ! FORM
    lead: turn 3
    ask_agent
      investigate-1
        investigate-1: turn 3
    lead: turn 4
    read_file
    remember
    lead: turn 5
    submit_answer
`
	form, rest, _ := strings.Cut(want, "FORM")
	tree := service.Tree()
	if !strings.HasPrefix(tree, form) || !strings.HasSuffix(tree, rest) {
		t.Errorf("the service shows\n%s", tree)
	}
	spans := inside(t, service)
	for _, span := range spans {
		above := spans[span.Parent]
		if span.Name == "judge-3" {
			holds(t, span, map[string]string{traces.Given: "List the files.", traces.CameOut: "Only a.py."})
			holds(t, above, map[string]string{traces.Given: `"why":"It is a piece of its own."`, traces.CameOut: "judge-3 reports:\n\nOnly a.py."})
		}
	}
	holds(t, step(t, service, "investigate-1: turn 3"), map[string]string{traces.Read: "Is that the only place?", traces.Wrote: "Yes."})
	holds(t, step(t, service, "submit_answer"), map[string]string{traces.CameOut: accepted})
	holds(t, step(t, service, "remember"), map[string]string{traces.Given: called.Text})
}

// claudeWork is what Claude Code 2.1.358 writes, in the same order: the first tool is
// done before the second one is there, and the real count of tokens comes last.
const (
	claudeAsks = `{"type":"system","subtype":"init"}
not JSON
{"type":"stream_event","event":{"type":"message_start","message":{"id":"m1","usage":{"output_tokens":1}}}}
{"type":"assistant","message":{"id":"m1","content":[{"type":"thinking","thinking":"I need its callers.","signature":"c2VhbGVk"}],"usage":{"input_tokens":5,"cache_read_input_tokens":20,"cache_creation_input_tokens":3,"output_tokens":1}}}
{"type":"assistant","message":{"id":"m1","content":[{"type":"tool_use","id":"a","name":"Grep","input":{"pattern":"old"}}],"usage":{"input_tokens":5,"cache_read_input_tokens":20,"cache_creation_input_tokens":3,"output_tokens":1}}}
{"type":"assistant","parent_tool_use_id":"a","message":{"id":"m9","content":[{"type":"text","text":"somebody else"}]}}
`
	claudeHears = `{"type":"user","message":{"content":[{"type":"tool_result","tool_use_id":"a","content":[{"type":"text","text":"a.py:1"}]}]}}
{"type":"assistant","message":{"id":"m1","content":[{"type":"tool_use","id":"b","name":"Read","input":{"file_path":"gone.py"}}],"usage":{"input_tokens":5,"cache_read_input_tokens":20,"cache_creation_input_tokens":3,"output_tokens":1}}}
{"type":"stream_event","event":{"type":"message_delta","usage":{"output_tokens":77}}}
{"type":"user","message":{"content":[{"type":"tool_result","tool_use_id":"b","is_error":true,"content":"There is no such file."},{"type":"tool_result","tool_use_id":"z","content":"unknown"}]}}
`
	claudeEnds = `{"type":"stream_event","event":{"type":"message_start","message":{"id":"m2"}}}
{"type":"assistant","message":{"id":"m2","content":[{"type":"text","text":"It is used."}]}}
{"type":"stream_event","event":{"type":"message_delta","usage":{"output_tokens":8}}}
{"type":"result","subtype":"success","result":"Done.","total_cost_usd":0.5,"num_turns":2,"structured_output":{"answers":[{"vulnerability":"CVE-1","answer":"affected","reason":"It is used."}]}}`
)

func TestAPersonSeesClaudeCodeWork(t *testing.T) {
	t.Parallel()
	const lines = claudeAsks + claudeHears + claudeEnds
	asked := question()
	asked.Repository = "acme/web"
	for name, end := range map[string]string{"with a line break": "\n", "without one": ""} {
		ctx, service, closed := watched(t)
		runner := &fakeRunner{installed: true, output: lines + end}
		var got []string
		answers, err := (&Reader{host(runner, "")}).Ask(ctx, project(t), asked, 5)
		if err != nil {
			t.Fatal(name, err)
		}
		closed()
		if answers.CostUSD != 0.5 || !strings.Contains(strings.Join(runner.got.Args, " "), `stream-json --verbose --include-partial-messages --settings {"showThinkingSummaries":true}`) {
			t.Errorf("%s: %v, %v", name, answers.CostUSD, runner.got.Args)
		}
		for _, line := range strings.Split(strings.TrimSpace(service.Tree()), "\n")[1:] {
			got = append(got, strings.TrimSpace(line))
		}
		want := []string{"lead", "lead: turn 1", "Grep", "Read ! There is no such file.", "lead: turn 2"}
		if !slices.Equal(got, want) {
			t.Errorf("%s: the service shows\n%s", name, service.Tree())
		}
		inside(t, service)
		first := step(t, service, "lead: turn 1")
		holds(t, first, map[string]string{traces.Wrote: "I need its callers."})
		if first.Values[traces.TokensIn] != 28 || first.Values[traces.TokensKnown] != 20 || first.Values[traces.TokensSaved] != 3 || first.Values[traces.TokensOut] != 77 {
			t.Errorf("%v", first.Values)
		}
		holds(t, step(t, service, "Grep"), map[string]string{traces.Given: `{"pattern":"old"}`, traces.CameOut: "a.py:1"})
		holds(t, step(t, service, "lead: turn 2"), map[string]string{traces.Read: "a.py:1", traces.Wrote: "It is used."})
	}
}

// slowly is Claude Code with a pause between its parts. A pause begins only after
// Mendwire has read all lines before it. So the steps never look shorter than the
// pause, however busy the computer is.
type slowly []string

func (slowly) Available(string) bool { return true }

func (s slowly) Run(ctx context.Context, command execx.Command) (string, error) {
	for i, lines := range s {
		if i > 0 {
			time.Sleep(200 * time.Millisecond)
		}
		if messages, err := script("cat <<'END'\n"+lines+"\nEND\n").Run(ctx, command); err != nil {
			return messages, err
		}
	}
	return "", nil
}

// A turn is shown after it is over, but with the time that it really took.
func TestAPersonSeesHowLongClaudeCodeTook(t *testing.T) {
	t.Parallel()
	ctx, service, closed := watched(t)
	asked := question()
	asked.Repository = "acme/web"
	if _, err := (&Reader{host(slowly{claudeAsks, claudeHears, claudeEnds}, "")}).Ask(ctx, project(t), asked, 5); err != nil {
		t.Fatal(err)
	}
	closed()
	inside(t, service)
	took := func(name string) time.Duration {
		span := step(t, service, name)
		return time.Duration(span.End - span.Start)
	}
	if grep, next := took("Grep"), took("lead: turn 2"); grep < 150*time.Millisecond || next < 150*time.Millisecond {
		t.Errorf("Grep took %s and the next turn %s", grep, next)
	}
	if tool, next := step(t, service, "Read"), step(t, service, "lead: turn 2"); next.Start < tool.End {
		t.Error("the next turn began before its tool was done")
	}
}

func TestClaudeCodeWorksAsBeforeWhenNobodyLooks(t *testing.T) {
	t.Parallel()
	runner := &fakeRunner{installed: true, output: `{"subtype":"success","structured_output":{"answers":[]}}`}
	if _, err := (&Reader{host(runner, "")}).Ask(t.Context(), project(t), question(), 5); err != nil {
		t.Fatal(err)
	}
	if args := strings.Join(runner.got.Args, " "); !strings.Contains(args, "--output-format json") || strings.Contains(args, "stream-json") {
		t.Error(args)
	}
}

// Somebody who looks at such work wants to know how far it came.
func TestAPersonSeesHowFarStoppedWorkCame(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		timeout time.Duration
		want    string
	}{
		"by the time":  {time.Second, "it ran out of time after 1s"},
		"by a person":  {0, "context canceled"},
		"team, time":   {time.Second, "it ran out of time after 1s"},
		"team, person": {0, "context canceled"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			watching, service, end := watched(t)
			ctx, stop := context.WithCancel(watching)
			defer stop()
			var asked atomic.Int32
			free := make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if asked.Add(1) > 1 { // the second answer never comes
					if tt.timeout == 0 {
						stop()
					}
					<-free
					return
				}
				fmt.Fprintf(w, `{"choices":[{"message":%s}],"usage":{"cost":0.1}}`, calls(listTool, in{}))
			}))
			defer server.Close()
			defer close(free)
			host, _ := provider(t)
			host.Config.Providers[0].URL, host.Config.Triage.Timeout = server.URL, tt.timeout
			if strings.HasPrefix(name, "team") {
				host.Config.Team.Enabled, host.Runner = true, crew(func(p *play) error {
					p.turn(lead)
					p.ask(teamRequest{Type: "tool", Agent: lead, Call: "0.0", Name: listTool, Arguments: "{}"})
					p.turn(lead)
					return nil
				})
			}
			question := question()
			question.Repository = "acme/web"
			if _, err := (&Reader{host}).Ask(ctx, project(t), question, 5); err == nil {
				t.Fatal("the work did not stop")
			}
			end()
			tree := service.Tree()
			if root := service.Spans()[0]; !strings.Contains(root.Problem, tt.want) {
				t.Errorf("the work ended with %q", root.Problem)
			}
			if !strings.Contains(tree, "\n    lead: turn 1\n    list_files\n    lead: turn 2 ! ") {
				t.Errorf("the service shows\n%s", tree)
			}
		})
	}
}

// The key of the service is for Mendwire alone.
func TestNoProgramGetsTheKeyOfTheService(t *testing.T) {
	t.Parallel()
	ctx, _, end := watched(t)
	asked := question()
	asked.Repository = "acme/web"
	claude := &fakeRunner{installed: true, output: `{"subtype":"success","structured_output":{"answers":[]}}`}
	alone := host(claude, "")
	getenv := alone.Getenv
	alone.Getenv = func(name string) string {
		if name == traces.Repositories || strings.HasPrefix(name, "OTEL_") {
			return tracestest.Key
		}
		return getenv(name)
	}
	if _, err := (&Reader{alone}).Ask(ctx, project(t), asked, 5); err != nil {
		t.Fatal(err)
	}
	var program execx.Command
	var told teamStart
	team, _ := teamHost(t, func(p *play) error {
		program, told = p.command, p.start
		p.look()
		return p.done()
	})
	if _, err := (&Reader{team}).Ask(ctx, project(t), asked, 5); err != nil {
		t.Fatal(err)
	}
	end()
	for name, all := range map[string]string{"Claude Code": fmt.Sprint(claude.got.Args, claude.got.Env, claude.got.Stdin), "the team": fmt.Sprintf("%v %v %+v", program.Args, program.Env, told)} {
		if strings.Contains(all, tracestest.Key) || strings.Contains(all, "OTEL_") || strings.Contains(all, traces.Repositories) {
			t.Errorf("%s hears of the service", name)
		}
	}
}
