package agent

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/journal"
	"github.com/yezz123/mendwire/internal/llm"
	"github.com/yezz123/mendwire/internal/memory"
)

// written runs work with a journal, and returns what is in it.
func written(t *testing.T, host Host, work func(Host)) (journal.Run, string) {
	t.Helper()
	folder := t.TempDir()
	notes, err := journal.Open(folder, journal.Start{Command: "test"})
	if err != nil {
		t.Fatal(err)
	}
	host.Journal = notes
	work(host)
	if err := notes.Close(0, nil); err != nil {
		t.Fatal(err)
	}
	runs, err := (&journal.Reader{Folder: folder}).Runs(time.Now())
	if err != nil || len(runs) != 1 || len(runs[0].Works) != 1 {
		t.Fatalf("%+v, %v", runs, err)
	}
	text, err := os.ReadFile(filepath.Join(folder, runs[0].ID+".jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	return runs[0], string(text)
}

func TestJournalFollowsOneAgent(t *testing.T) {
	t.Parallel()
	host, _ := provider(t, calls(searchTool, in{"text": "old", "files": "*.py"}), calls(readTool, in{"path": "gone.py"}), calls(submitTool, in{"answers": []in{}}))
	run, text := written(t, host, func(host Host) {
		asked := question()
		asked.Repository, asked.Package = "acme/web", "next"
		if _, err := (&Reader{host}).Ask(t.Context(), project(t), asked, 5); err != nil {
			t.Error(err)
		}
	})
	work := run.Works[0]
	if work.Kind != "triage-vulnerability" || work.Repository != "acme/web" || work.Subject != "next" || work.Model != "test/m" || work.Runs != "agent" || work.BudgetUSD != 5 {
		t.Errorf("%+v", work.Job)
	}
	if work.State != journal.Finished || work.Total.Turns != 3 || len(work.Agents) != 1 || work.Agents[0].Tools != 2 || work.Agents[0].Last != "read_file gone.py" {
		t.Errorf("%+v", work)
	}
	if !strings.Contains(text, `"target":"*.py"`) || strings.Contains(text, "old") { // it may be a line of the project
		t.Errorf("the journal should name the files, but not what the agent searched for:\n%s", text)
	}
}

// The name comes from the model, so it can repeat what the model was asked.
func TestJournalDoesNotNameAToolThatAModelMadeUp(t *testing.T) {
	t.Parallel()
	host, _ := provider(t, calls("is_left_pad_affected", in{"path": "left-pad.js"}), calls(readTool, in{"path": "a.py"}), calls(submitTool, in{"answers": []in{}}))
	run, text := written(t, host, func(host Host) {
		if _, err := (&Reader{host}).Ask(t.Context(), project(t), question(), 5); err != nil {
			t.Error(err)
		}
	})
	if agent := run.Works[0].Agents[0]; agent.Tools != 2 || agent.Last != "read_file a.py" {
		t.Errorf("%+v", agent)
	}
	if !strings.Contains(text, `"name":"unknown tool"`) || strings.Contains(text, "left") {
		t.Errorf("the journal should say that a tool was made up, and nothing of its name:\n%s", text)
	}
}

func TestJournalFollowsATeam(t *testing.T) {
	t.Parallel()
	host, _ := teamHost(t, func(p *play) error {
		p.turn(lead)
		p.turn("investigate-1")
		p.tool("investigate-1", readTool, in{"path": "a.py"})
		p.ask(teamRequest{Type: "output", Agent: lead, Tool: "graph_callers", Text: "main() <- a.py:1"})
		p.turn(lead)
		p.submit()
		return nil
	})
	run, text := written(t, host, func(host Host) {
		if _, err := (&Reader{host}).Ask(t.Context(), project(t), question(), 5); err != nil {
			t.Error(err)
		}
	})
	work := run.Works[0]
	if work.Runs != "team" || work.Total.Turns != 3 || len(work.Agents) != 2 || work.Agents[0].Total.Turns != 2 || work.Agents[1].Name != "investigate-1" || work.Maps.Answers != 1 {
		t.Errorf("%+v", work)
	}
	if strings.Contains(text, "old()") || strings.Contains(text, "main()") {
		t.Errorf("the journal holds code:\n%s", text)
	}
}

// A fact can say where private data is, and a decision repeats what a person wrote. The
// memory is the only place for both.
func TestJournalLeavesOutWhatATeamRemembers(t *testing.T) {
	t.Parallel()
	var given []memory.Fact
	host, _ := teamHost(t, func(p *play) error {
		given = p.start.Facts
		p.turn(lead)
		p.tool(lead, readTool, in{"path": "a.py"})
		p.remember(called)
		p.remember(saying("the new one"))
		p.turn(lead)
		p.submit()
		return nil
	})
	store(t, host, "acme/web", time.Now(), saying("the old one"))
	closed := memory.Fact{Kind: memory.Decision, Text: "The update was closed. `ana` wrote: \"Not now\"", Link: "https://github.com/acme/web/pull/7", Learned: time.Now().UTC().Format(time.DateOnly)}
	host.Decisions = memory.Decisions{"acme/web": {closed}}
	_, text := written(t, host, func(host Host) {
		if err := ask(t, host, project(t)); err != nil {
			t.Error(err)
		}
	})
	if got := stored(t, host, "acme/web"); len(got) != 3 {
		t.Errorf("the memory has %q", got)
	}
	if !slices.Contains(given, closed) {
		t.Errorf("the team got %+v", given)
	}
	for _, part := range []string{called.Text, "the new one", "the old one", "was closed", "ana", "Not now", closed.Link} {
		if strings.Contains(text, part) {
			t.Errorf("%q is in the journal:\n%s", part, text)
		}
	}
}

func TestJournalCountsClaudeCodesTokens(t *testing.T) {
	t.Parallel()
	const reply = `{"subtype":"success","result":"Done.","total_cost_usd":0.5,"num_turns":4,"usage":{"input_tokens":1},"modelUsage":{` +
		`"a":{"inputTokens":10,"cacheReadInputTokens":100,"cacheCreationInputTokens":1000,"outputTokens":5},"b":{"inputTokens":1,"outputTokens":2}}}`
	run, _ := written(t, host(&fakeRunner{output: reply}, "k"), func(host Host) {
		if _, err := (&Agent{host}).Run(t.Context(), task(t)); err != nil {
			t.Error(err)
		}
	})
	want := journal.Total{Turns: 4, Usage: llm.Usage{Input: 1111, Cached: 100, Output: 7}, CostUSD: 0.5}
	if run.Total != want || run.Works[0].Runs != "claude" || run.Works[0].Kind != "repair-update" {
		t.Errorf("%+v, want %+v", run, want)
	}
}

func TestJournalSaysWhyAnAgentFailed(t *testing.T) {
	t.Parallel()
	host, _ := provider(t, says("no"))
	run, _ := written(t, host, func(host Host) { _, _ = (&Reader{host}).Ask(t.Context(), project(t), question(), 5) })
	if work := run.Works[0]; work.State != journal.Failed || !strings.Contains(work.Error, "no usable answer") {
		t.Errorf("%+v", work)
	}
}
