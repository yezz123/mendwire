package agent

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/llm"
	"github.com/yezz123/mendwire/internal/memory"
	"github.com/yezz123/mendwire/internal/parallel"
	"github.com/yezz123/mendwire/internal/redact"
	"github.com/yezz123/mendwire/internal/triage"
	"github.com/yezz123/mendwire/skills"
)

// A team is several agents that work on one job. The program mendwire-team, whose
// source is in the folder team, decides who does what. It gets no key, and asks
// Mendwire for every request to the model and every use of a tool for files. So
// the limits of a single agent also hold for a team, whatever its agents are
// told by the texts they read.
const (
	teamProgram = "mendwire-team"
	// teamVersion changes when an older program would not understand Mendwire.
	teamVersion = 6
	// teamGoodbye is how long the program may take to end after the work.
	teamGoodbye = 15 * time.Second
	// teamTimeout holds for a job without a limit.
	teamTimeout = time.Hour
)

// teamStart is the first line that the program reads.
type teamStart struct {
	Version int    `json:"version"`
	Skill   string `json:"skill"` // the instructions for the job
	Task    string `json:"task"`
	// Tools are for the project's files and for guides, which Mendwire both carries
	// out. Changes names those that change files.
	// Submit hands in the answer. Without it, the lead's last message is the
	// answer.
	Tools   []llm.Tool `json:"tools"`
	Changes []string   `json:"changes"`
	Submit  *llm.Tool  `json:"submit,omitempty"`
	// Helpers and Depth limit the team. 0 is no limit.
	Helpers int `json:"helpers"`
	Depth   int `json:"depth"`
	// Facts are what earlier teams learned about the project. A team with a memory
	// gets an empty list when there are none, and one without a memory no list.
	Facts []memory.Fact `json:"facts,omitzero"`
	// Graph is the folder with the code to draw a graph of, or empty.
	Graph string `json:"graph,omitempty"`
	// Scratch is a folder that is deleted after the work.
	Scratch string `json:"scratch"`
}

// teamRequest is what the program asks for, one on each line.
type teamRequest struct {
	ID int `json:"id"`
	// Type is "model" for the agent's next turn, "tool" for the use of a tool for
	// files, "output" for a text from one of the program's own tools, "remember" for
	// a fact that the lead wants to keep, and "finish" when the lead is done.
	Type  string `json:"type"`
	Agent string `json:"agent"`
	// From says who gave the agent its work, and Call which use of a tool the request
	// is for. Both are only for a person who looks on.
	From origin `json:"from"`
	Call string `json:"call"`
	// Messages are the whole conversation. Tools come with its first request.
	Messages []llm.Message `json:"messages"`
	Tools    []llm.Tool    `json:"tools"`
	// Name is a tool for files. Arguments are for that tool, or the answer.
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
	// Text is the output, the lead's last message, or what a fact says.
	Text string `json:"text"`
	// Tool is the program's tool that made the output, such as "graph_callers".
	Tool string `json:"tool"`
	// Kind, File, Line and Quote belong to a fact, as in memory.Fact.
	Kind  memory.Kind `json:"kind"`
	File  string      `json:"file"`
	Line  int         `json:"line"`
	Quote string      `json:"quote"`
}

// teamReply answers the request with the same ID.
type teamReply struct {
	ID      int         `json:"id"`
	Message llm.Message `json:"message,omitempty"`
	Output  string      `json:"output,omitempty"`
	// Error ends the work of a helper. After "remember", it says why the fact is
	// not kept, and after "finish", what the lead has to do first.
	Error string `json:"error,omitempty"`
}

var (
	// errTeamGone says that the program ended, so nobody waits for an answer.
	errTeamGone = errors.New(teamProgram + " ended before the work was done")
	// errCrashed stops a team in which Mendwire itself crashed.
	errCrashed = errors.New("a crash of Mendwire")
)

// runTeam lets a team work until its lead is done.
func (h Host) runTeam(ctx context.Context, model config.Model, work job) (Result, error) {
	root, err := os.OpenRoot(work.dir)
	if err != nil {
		return Result{}, err
	}
	defer root.Close()
	// The program runs in this folder and not in the checkout, where Bun could
	// find settings of a stranger.
	scratch, err := os.MkdirTemp("", teamProgram+"-")
	if err != nil {
		return Result{}, err
	}
	defer os.RemoveAll(scratch)

	limit := cmp.Or(work.timeout, teamTimeout)
	ctx, cancel := context.WithTimeoutCause(ctx, limit, outOfTime(limit))
	defer cancel()
	ctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	helpers := model
	if name := h.Config.Team.HelpersModel; name != "" {
		if helpers, err = h.Config.FindModel(name); err != nil {
			return Result{}, fmt.Errorf("the model of the helpers %w", err)
		}
	}
	t := newTeam(voice{h.client(model), model}, work, root, h.Config.Team.Parallel, stop)
	t.helpers = voice{h.client(helpers), helpers}
	t.started, t.timeout = time.Now(), limit
	defer context.AfterFunc(ctx, t.wake)()
	go t.stopWhenAsked(ctx)

	start, err := h.teamStart(ctx, t, scratch)
	if err != nil {
		return Result{}, err
	}
	if h.Trace != nil {
		t.record = &TeamRun{Project: t.project}
	}
	command := execx.Command{Dir: scratch, Name: teamProgram, Timeout: limit + teamGoodbye}
	result, err := t.outcome(ctx, t.run(ctx, h.Runner, command, start))
	var kept []string
	if err == nil {
		kept = h.keep(t.project, t.facts) // nobody adds any, now that the program is gone
	}
	if t.record != nil {
		t.record.Kept = kept
		h.Trace.add(*t.record)
	}
	return result, err
}

func (h Host) teamStart(ctx context.Context, t *team, scratch string) (teamStart, error) {
	dir, err := filepath.Abs(t.work.dir)
	if err != nil {
		return teamStart{}, err
	}
	settings := h.Config.Team
	t.guides = h.shelf(t.work)
	start := teamStart{
		Version: teamVersion, Skill: skills.Text(t.work.skill), Task: t.work.task(), Tools: append(t.space.tools(), t.guides.tools()...), Changes: []string{},
		Helpers: settings.Helpers, Depth: settings.Depth, Scratch: scratch,
	}
	t.project = cmp.Or(t.work.repository, dir)
	for _, tool := range start.Tools {
		if changes(tool.Name) {
			start.Changes = append(start.Changes, tool.Name)
		}
	}
	if t.work.schema != "" {
		submit := submission(t.work.schema)
		start.Submit = &submit
	}
	switch {
	case settings.Memory && h.Memory != "":
		// A job that changes code writes a pull request that everybody can read,
		// unless GitHub said that the repository is private. So it reads no facts.
		// Nor does a second look: the facts can be from those whom it has to doubt.
		start.Facts = []memory.Fact{}
		if (!t.work.edit || t.work.private) && t.work.skill != skills.SecondLook && t.work.skill != skills.DoubtCode {
			start.Facts = h.recall(ctx, t.space, t.project)
		}
		if t.work.edit { // a line that it quotes may never be merged
			t.noFacts = "a job that changes code adds none"
		}
	case len(h.Plant) > 0:
		return teamStart{}, errors.New("facts are planted, but the team has no memory")
	default:
		t.noFacts = "this team has no memory"
	}
	if settings.Graph {
		start.Graph = dir
	}
	return start, nil
}

// run starts the program and answers its requests until it ends. When Mendwire
// crashes meanwhile, it crashes too, but only after everything has ended.
func (t *team) run(ctx context.Context, runner execx.Runner, command execx.Command, start teamStart) error {
	input, to, err := os.Pipe()
	if err != nil {
		return err
	}
	defer to.Close()
	from, output := io.Pipe()
	command.Input, command.Stdout = input, output

	var messages string
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		defer func() {
			_ = input.Close() // nobody has to wait until the program reads
			_ = output.Close()
		}()
		t.guard(func() { messages, err = runner.Run(ctx, command) })
	}()
	garbled := t.talk(ctx, start, to, from)
	<-ended
	if crash := t.crash.Load(); crash != nil {
		panic(*crash)
	}
	if t.record != nil {
		for line := range strings.Lines(messages) {
			if line = strings.TrimRight(line, "\r\n"); strings.HasPrefix(line, "memory: ") {
				t.record.MemoryErrors = append(t.record.MemoryErrors, line)
			}
		}
	}
	err = cmp.Or(garbled, err, errTeamGone)
	if message := redact.LastLine(messages); message != "" {
		err = fmt.Errorf("%w: %s", err, message)
	}
	return err
}

// guard does work in a goroutine of its own. A crash there would end the whole
// program, and with it the work on all other projects. So it only stops the team, and
// run brings it to the caller, who can catch it.
func (t *team) guard(work func()) {
	defer func() {
		if value := recover(); value != nil {
			crash := parallel.NewCrash(value)
			t.crash.CompareAndSwap(nil, &crash)
			t.stop(errCrashed)
		}
	}()
	work()
}

// talk answers requests side by side, because agents mostly wait for the model.
func (t *team) talk(ctx context.Context, start teamStart, to io.Writer, from *io.PipeReader) error {
	var answers sync.WaitGroup
	defer answers.Wait()
	defer func() { _ = from.Close() }()
	defer t.stop(errTeamGone)

	var writing sync.Mutex
	encoder := json.NewEncoder(to)
	send := func(line any) {
		writing.Lock()
		defer writing.Unlock()
		_ = encoder.Encode(line) // it fails only when the program is gone
	}
	send(start)
	decoder := json.NewDecoder(from)
	for {
		var request teamRequest
		switch err := decoder.Decode(&request); {
		case errors.Is(err, io.EOF):
			return nil
		case err != nil:
			return fmt.Errorf("%s sent something that is no request: %w", teamProgram, err)
		}
		answers.Go(func() { t.guard(func() { send(t.answer(ctx, request)) }) })
	}
}

// outcome says how the work ended. The problem is what the program left behind.
func (t *team) outcome(ctx context.Context, problem error) (Result, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.lost {
		t.result.CostUSD = max(t.result.CostUSD, t.work.budgetUSD)
	}
	cause := context.Cause(ctx)
	switch {
	case t.done: // whatever happened to the program after that
		return t.result, nil
	case cause != nil && !errors.Is(cause, errTeamGone): // Mendwire stopped the program
		return t.result, cause
	case len(t.members) == 0: // it most likely did not even start
		return t.result, fmt.Errorf("%w: %w", ErrUnavailable, problem)
	}
	return t.result, fmt.Errorf("%w: %w: %w", triage.ErrUnfinished, triage.ErrBroken, problem)
}
