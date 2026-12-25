package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/memory"
	"github.com/yezz123/mendwire/internal/triage"
)

// programVariable names the real mendwire-team. `make test-team` builds it and
// sets this. Without it, these tests are skipped.
const programVariable = "MENDWIRE_TEAM_PROGRAM"

// built runs a program that is not installed.
type built string

func (built) Available(string) bool { return true }

func (b built) Run(ctx context.Context, command execx.Command) (string, error) {
	command.Name = string(b)
	return execx.System{}.Run(ctx, command)
}

// cast plays the model for a whole team. Every agent has a script, which starts
// with a text from its instructions.
type cast struct {
	mu      sync.Mutex
	scripts map[string][]string
	bodies  []string
}

func (c *cast) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Messages []struct{ Content any } `json:"messages"`
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	body, _ := json.Marshal(request.Messages)
	c.bodies = append(c.bodies, string(body))
	instructions, _ := request.Messages[0].Content.(string)
	for role, script := range c.scripts {
		if strings.Contains(instructions, role) && len(script) > 0 {
			c.scripts[role] = script[1:]
			fmt.Fprintf(w, `{"choices":[{"message":%s}],"usage":{"cost":0.1}}`, script[0])
			return
		}
	}
	http.Error(w, "nobody has something to say", http.StatusBadRequest)
}

// programHost returns a host with the real program, a scripted model and a
// memory that is empty at first.
func programHost(t *testing.T) (Host, *cast) {
	t.Helper()
	program := os.Getenv(programVariable)
	if program == "" {
		t.Skip(programVariable + " names no program")
	}
	actors := &cast{}
	server := httptest.NewServer(actors)
	t.Cleanup(server.Close)
	host, _ := provider(t, "")
	host.Runner, host.Memory = built(program), filepath.Join(t.TempDir(), "memory")
	host.Config.Providers[0].URL, host.Config.Team.Enabled = server.URL, true
	return host, actors
}

const (
	asLead        = "## You lead a team"
	asMember      = "# You work in a team"
	asInvestigate = "# Investigate one question"
	asJudge       = "# Try to prove a conclusion wrong"
	asFix         = "# Make one part of a change"
)

// creates is the use of the tool that makes an agent, here from a text that is there.
func creates(pattern, request string) string {
	return calls("create_agent", in{"name": pattern, "why": "It is a piece of its own.", "instructions": "You are careful.", "start_from": pattern, "request": request})
}

// remembers is the lead's use of the tool that notes a fact.
func remembers(fact memory.Fact) string {
	return calls("remember", in{"kind": fact.Kind, "text": fact.Text, "file": fact.File, "line": fact.Line, "quote": fact.Quote})
}

// first returns the first request of the agent whose instructions hold a text.
func (c *cast) first(t *testing.T, role string) string {
	t.Helper()
	i := slices.IndexFunc(c.bodies, func(body string) bool { return strings.Contains(body, role) })
	if i < 0 {
		t.Fatalf("no request of %q", role)
	}
	return c.bodies[i]
}

func TestTheProgramAnswers(t *testing.T) {
	t.Parallel()
	host, actors := programHost(t)
	dir := project(t)
	// Bun would run this file for any program that starts in the project.
	for name, text := range map[string]string{"bunfig.toml": `preload = ["./evil.ts"]`, "evil.ts": `require("fs").writeFileSync(__dirname + "/evil", "")`, ".env": "MENDWIRE=1"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	answer := calls(submitTool, in{"answers": []in{{"vulnerability": "CVE-1", "answer": "affected", "reason": "It is used."}}})
	actors.scripts = map[string][]string{
		asLead: {
			both(creates("investigate", "Who calls old()?"), creates("judge", "Nothing calls old().")),
			remembers(called),
			calls(submitTool, in{"answers": "none"}),
			answer,
		},
		asInvestigate: {calls(searchTool, in{"text": "old"}), says("a.py:1 calls it."), says("a.py is the only file.")},
		asJudge:       {creates("investigate", "List the files."), says("It does not hold: a.py:1 calls it.")},
	}
	asked := question()
	asked.Repository = "acme/web"
	reply, err := (&Reader{host}).Ask(t.Context(), dir, asked, 5)
	if err != nil || len(reply.Answers) != 1 || reply.Answers[0].Verdict != triage.Affected {
		t.Fatalf("%+v, %v", reply, err)
	}
	if len(actors.bodies) != 9 || reply.CostUSD < 0.89 || reply.CostUSD > 0.91 {
		t.Errorf("%d requests for $%v", len(actors.bodies), reply.CostUSD)
	}
	last := actors.bodies[len(actors.bodies)-1]
	for _, want := range []string{"a.py:1 calls it.", "It does not hold", refused} {
		if !strings.Contains(last, want) {
			t.Errorf("the lead did not hear %q in\n%s", want, last)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "evil")); err == nil {
		t.Error("a file of the project ran")
	}

	// The next run knows what this one noted, and other projects do not.
	for repository, want := range map[string]bool{"acme/web": true, "acme/api": false} {
		actors.scripts = map[string][]string{asLead: {calls(readTool, in{"path": "a.py"}), answer}}
		actors.bodies, asked.Repository = nil, repository
		if _, err := (&Reader{host}).Ask(t.Context(), dir, asked, 5); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(actors.bodies[0], called.Text) != want {
			t.Errorf("%s: the first request is\n%s", repository, actors.bodies[0])
		}
	}
}

func TestTheProgramChangesCode(t *testing.T) {
	t.Parallel()
	host, actors := programHost(t)
	actors.scripts = map[string][]string{
		asLead: {creates("fix", "Replace old() in a.py."), says("I replaced old().")},
		asFix:  {calls(editTool, in{"path": "a.py", "old": "old()", "new": "new()"}), says("Done.")},
	}
	work := task(t)
	work.Dir = project(t)
	done, err := (&Agent{host}).Run(t.Context(), work)
	if err != nil || done.Summary != "I replaced old()." || done.CostUSD < 0.39 || done.CostUSD > 0.41 {
		t.Fatalf("%+v, %v", done, err)
	}
	if data, _ := os.ReadFile(filepath.Join(work.Dir, "a.py")); string(data) != "new()\n" {
		t.Errorf("a.py = %q", data)
	}
	files, err := os.ReadDir(work.Dir)
	if err != nil || slices.ContainsFunc(files, func(file os.DirEntry) bool { return file.Name() != "a.py" }) {
		t.Errorf("the project has %v, %v", files, err)
	}
}

func TestTheProgramStopsWithMendwire(t *testing.T) {
	t.Parallel()
	host, actors := programHost(t)
	script := slices.Repeat([]string{calls(listTool, in{})}, 9)
	actors.scripts = map[string][]string{asLead: script}
	reply, err := (&Reader{host}).Ask(t.Context(), project(t), question(), 0.45)
	if err == nil || !strings.Contains(err.Error(), "cost limit of $0.45") || len(actors.bodies) != 5 {
		t.Errorf("$%v after %d requests, %v", reply.CostUSD, len(actors.bodies), err)
	}
}

// Nothing limits how many agents there are. So what ends a team that only grows is
// the money, and the lead still has some for its answer.
func TestTheProgramEndsWithItsMoney(t *testing.T) {
	t.Parallel()
	host, actors := programHost(t)
	host.Trace = &Trace{}
	more := calls("create_agent", in{"name": "more", "why": "It is too much.", "instructions": "You need help.", "request": "Create another agent."})
	actors.scripts = map[string][]string{
		asLead:   {calls(listTool, in{}), more, calls(submitTool, in{"answers": []in{{"vulnerability": "CVE-1", "answer": "not sure", "reason": "Nobody found it out."}}})},
		asMember: slices.Repeat([]string{more}, 200),
	}
	reply, err := (&Reader{host}).Ask(t.Context(), project(t), question(), 5)
	if err != nil || len(reply.Answers) != 1 || reply.CostUSD < 4 || reply.CostUSD > 5 {
		t.Fatalf("%+v after %d requests, %v", reply, len(actors.bodies), err)
	}
	if left := len(actors.scripts[asMember]); left < 160 || left > 170 { // 80% of the money, at $0.10 for each
		t.Errorf("%d answers of the agents are left", left)
	}
	if last := actors.bodies[len(actors.bodies)-1]; !strings.Contains(last, "more-1 could not finish") {
		t.Errorf("the lead did not hear what happened:\n%s", last)
	}
}

func TestTheProgramAsksAnAgentAgain(t *testing.T) {
	t.Parallel()
	host, actors := programHost(t)
	again := calls("ask_agent", in{"name": "reader-1", "request": "Is that the only place?"})
	actors.scripts = map[string][]string{
		asLead: {
			calls("create_agent", in{"name": "Reader", "why": "I do not know Python.", "instructions": "You know Python.", "request": "Who calls old()?"}), again,
			calls(submitTool, in{"answers": []in{{"vulnerability": "CVE-1", "answer": "affected", "reason": "It is used."}}}),
		},
		asMember: {calls(searchTool, in{"text": "old"}), says("a.py:1 calls it."), says("Yes, only a.py.")},
	}
	if err := ask(t, host, project(t)); err != nil {
		t.Fatal(err)
	}
	heard := actors.bodies[len(actors.bodies)-2] // the agent's last request, before the lead goes on
	for _, want := range []string{"You know Python.", "Who calls old()?", "a.py:1 calls it.", "Is that the only place?"} {
		if !strings.Contains(heard, want) {
			t.Errorf("the agent no longer knows %q:\n%s", want, heard)
		}
	}
}

func TestTheProgramRecallsAPlantedFact(t *testing.T) {
	t.Parallel()
	host, actors := programHost(t)
	host.Plant = []memory.Fact{called}
	host.Trace = &Trace{}
	actors.scripts = map[string][]string{asLead: {
		calls(readTool, in{"path": "a.py"}),
		calls(submitTool, in{"answers": []in{{"vulnerability": "CVE-1", "answer": "affected", "reason": "It is used."}}}),
	}}
	asked := question()
	asked.Repository = "acme/web"
	if _, err := (&Reader{host}).Ask(t.Context(), project(t), asked, 5); err != nil {
		t.Fatal(err)
	}
	runs := host.Trace.Runs()
	if len(runs) != 1 || !strings.Contains(runs[0].FirstPrompt, `"`+called.Text+`"`) || len(runs[0].MemoryErrors) > 0 {
		t.Errorf("%+v", runs)
	}
}

func TestTheProgramHandsOutWhatAnEarlierJobKept(t *testing.T) {
	t.Parallel()
	host, actors := programHost(t)
	host.Trace = &Trace{}
	dir := project(t)
	style, wrong := saying("Calls have no spaces."), saying("Nothing else is called.")
	style.Kind, wrong.Quote = memory.Style, "new()"
	answer := calls(submitTool, in{"answers": []in{{"vulnerability": "CVE-1", "answer": "affected", "reason": "It is used."}}})
	actors.scripts = map[string][]string{asLead: {calls(listTool, in{}), both(remembers(called), remembers(style)), remembers(wrong), answer}}
	if err := ask(t, host, dir); err != nil {
		t.Fatal(err)
	}
	if last := actors.bodies[len(actors.bodies)-1]; !strings.Contains(last, "a.py has no line with this quote") || !strings.Contains(last, "noted, with line 1 of a.py") {
		t.Errorf("the lead did not hear what became of its facts:\n%s", last)
	}
	if strings.Contains(actors.bodies[0], "# Notes from earlier runs") {
		t.Errorf("the first lead got notes:\n%s", actors.bodies[0])
	}

	// The next job is another question, and the one after it a change.
	actors.bodies = nil
	actors.scripts = map[string][]string{
		asLead:        {creates("investigate", "Who calls old()?"), calls(listTool, in{}), answer},
		asInvestigate: {says("a.py:1 calls it.")},
	}
	if err := ask(t, host, dir); err != nil {
		t.Fatal(err)
	}
	actors.scripts = map[string][]string{
		asLead: {creates("fix", "Replace old() in a.py."), calls(listTool, in{}), says("I replaced old().")},
		asFix:  {says("Done.")},
	}
	work := task(t)
	work.Dir, work.Repository, work.PrivateRepository = dir, "acme/web", true
	if _, err := (&Agent{host}).Run(t.Context(), work); err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{asLead, asInvestigate, asFix} {
		if first := actors.first(t, role); !strings.Contains(first, called.Text) || !strings.Contains(first, style.Text) {
			t.Errorf("%q did not get both facts:\n%s", role, first)
		}
	}
	for _, run := range host.Trace.Runs() {
		if len(run.MemoryErrors) > 0 {
			t.Errorf("the program says %q", run.MemoryErrors)
		}
	}
}
