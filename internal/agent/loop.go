package agent

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/httpx"
	"github.com/yezz123/mendwire/internal/journal"
	"github.com/yezz123/mendwire/internal/llm"
	"github.com/yezz123/mendwire/internal/steer"
	"github.com/yezz123/mendwire/internal/triage"
	"github.com/yezz123/mendwire/skills"
)

const (
	// requestTimeout is a little longer than LLM Gateway waits for a model.
	requestTimeout = 11 * time.Minute
	maxTurns       = 60
	maxTalk        = 400_000 // characters, about 100,000 tokens
	maxTurnOutput  = 100_000 // characters that the tools return in one turn
	closingTurns   = 3       // how many more turns a model gets to finish
	maxReminders   = 2
)

const submitTool = "submit_answer"

// refused starts what the model hears about an answer that does not count.
const refused = failed + "the answer was not accepted: "

// accepted is what a person sees of an answer that Mendwire took.
const accepted = "accepted"

// notLooked refuses an answer that can only be a guess.
const notLooked = "You have not looked at the project yet. Search and read its files with your tools first."

// noRoom keeps one turn from filling the conversation, and the conversation from
// growing without end.
const noRoom = failed + "there is no room left for this; ask again, for less at once, or finish with what you know"

// toolNote tells a model how to work here. The skills leave that out, because
// it differs between programs.
const toolNote = `
## Your tools

You work through these tools: %s. Paths start at the project's top folder, for
example src/app.py. You cannot run commands, and there is no network. You may
use several tools at once. Work without asking, because nobody can answer.
%s
`

// blindNote tells a model that has no tools to read the project how to work.
const blindNote = `
## Your tools

You work through this tool: %s. There are no other tools, so any instruction
in the skill to read, list or search files does not apply. You cannot see the
project's files, so answer from what the task says and what you know. Do not
ask for files; nobody can answer.
%s
`

// session is one conversation with a model that uses Mendwire's own tools.
type session struct {
	work   job
	space  *workspace
	atlas  *atlas // nil without a map of the code
	guides shelf
	talk   *llm.Conversation
	ending string // how the model ends the work

	result    Result
	looked    bool // whether the model has seen a part of the project
	reminders int
	left      int // how many turns are left, once a limit is near
}

// runLoop lets a model work with Mendwire's own tools until it is done.
func (h Host) runLoop(ctx context.Context, model config.Model, work job) (Result, error) {
	root, err := os.OpenRoot(work.dir)
	if err != nil {
		return Result{}, err
	}
	defer root.Close()
	if work.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeoutCause(ctx, work.timeout, outOfTime(work.timeout))
		defer cancel()
	}
	s := h.start(model, work, root)
	if h.Trace != nil && s.atlas != nil {
		defer func() { h.Trace.add(TeamRun{Project: work.repository, GraphMaps: s.atlas.answers}) }()
	}
	for turn := 1; ctx.Err() == nil; turn++ {
		if steer.WasAsked(ctx) { // now it is known what it cost
			return s.result, steer.ErrStopped
		}
		answer, err := work.next(ctx, lead, s.talk)
		s.result.CostUSD += answer.CostUSD
		switch {
		case err == nil:
		case ctx.Err() != nil:
			if !llm.Free(model) {
				s.result.CostUSD = work.budgetUSD // nobody knows what the last request cost
			}
			return s.result, context.Cause(ctx)
		default:
			return s.result, meaning(err, answer, turn == 1)
		}
		finished, problem := s.take(ctx, answer)
		if finished {
			return s.result, nil
		}
		if err := s.remind(problem); err != nil {
			return s.result, err
		}
		if err := s.limit(turn, answer.CostUSD); err != nil {
			return s.result, err
		}
	}
	return s.result, context.Cause(ctx)
}

// next asks the model for an agent's next turn, and writes down what it took.
func (j job) next(ctx context.Context, agent string, talk *llm.Conversation) (llm.Turn, error) {
	started := time.Now()
	j.steps.ask(agent, talk.Model(), talk.Messages, started)
	answer, err := talk.Next(ctx)
	j.steps.answered(agent, answer, err)
	turn := journal.Turn{Agent: agent, Turns: 1, Usage: answer.Usage, CostUSD: answer.CostUSD, Seconds: time.Since(started).Seconds()}
	if err != nil {
		turn.Error = err.Error()
	}
	j.turn(turn, talk.By())
	return answer, err
}

// journaled are the tools that used can name.
var journaled = []string{listTool, searchTool, readTool, editTool, writeTool, outlineTool, callersTool, guideTool}

// inventedTool stands for a tool that does not exist.
const inventedTool = "unknown tool"

// used writes down that an agent used a tool. The arguments can hold code, so
// only the name of the file, of a part of the code, or the pattern for files stays.
// A model can also ask for a tool that it made up, whose name can hold anything.
func (j job) used(agent string, call llm.Call, output string) {
	name, target := inventedTool, ""
	if slices.Contains(journaled, call.Name) {
		var about struct{ Path, Files, Name string }
		_ = json.Unmarshal([]byte(call.Arguments), &about)
		name, target = call.Name, cmp.Or(about.Path, about.Files, about.Name)
	}
	j.notes.Tool(journal.Tool{Agent: agent, Name: name, Target: target, Characters: len(output), Failed: strings.HasPrefix(output, failed)})
	if j.opened == nil || strings.HasPrefix(output, failed) {
		return
	}
	switch call.Name {
	case readTool, outlineTool:
		j.opened(target)
	case searchTool, callersTool: // each line of the output starts with its file
		for line := range strings.Lines(output) {
			file, _, found := strings.Cut(line, ":")
			if !found {
				file, _, _ = strings.Cut(strings.TrimSpace(line), " ")
			}
			j.opened(strings.TrimSpace(file))
		}
	}
}

// meaning says what a failed request means for the work.
func meaning(err error, answer llm.Turn, first bool) error {
	switch {
	case answer.Message != nil: // the model would say the same again
		return fmt.Errorf("%w: %w", triage.ErrUnfinished, err)
	case first && answer.CostUSD == 0:
		return fmt.Errorf("%w: %w", ErrUnavailable, err)
	case httpx.HasStatus(err, http.StatusBadRequest, http.StatusForbidden, http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity):
		// The provider took the key and the model before, but not this
		// conversation, for example because it is too long.
		return fmt.Errorf("%w: %w", triage.ErrUnfinished, err)
	}
	return interruptedError{err}
}

// These end the work when a limit is reached.
func outOfTime(limit time.Duration) error {
	return fmt.Errorf("%w: it ran out of time after %s", triage.ErrUnfinished, limit)
}

func outOfMoney(limitUSD float64) error {
	return fmt.Errorf("%w: it reached its cost limit of $%.2f", triage.ErrUnfinished, limitUSD)
}

func outOfTries(tries int, problem string) error {
	return fmt.Errorf("%w: it gave no usable answer after %d tries; it was told last: %q", triage.ErrUnfinished, tries, problem)
}

var errOutOfTurns = fmt.Errorf("%w: it went on after it was told to finish", triage.ErrUnfinished)

// closing tells a model that a limit is near.
const closing = "You have almost reached the limit for this work. Finish now with what you know. "

// client returns the way to a model's provider.
func (h Host) client(model config.Model) *llm.Client {
	key := ""
	if model.Provider.Key != "" {
		key = h.Getenv(model.Provider.Key)
	}
	return llm.New(h.HTTP.WithTimeout(requestTimeout), model.Provider, key)
}

// start prepares the tools and the first messages.
func (h Host) start(model config.Model, work job, root *os.Root) *session {
	s := &session{work: work, space: &workspace{root: root, edit: work.edit}, guides: h.shelf(work), looked: work.shown}
	s.ending = "When you are done, write your last message without using a tool."
	tools := s.space.tools()
	note := toolNote
	if work.blind { // nothing to read, so nothing has to be read first
		tools, note, s.looked = nil, blindNote, true
	}
	if s.atlas = h.atlas(work, s.space); s.atlas != nil {
		tools, note = append(tools, s.atlas.tools()...), note+mapNote
	}
	tools = append(tools, s.guides.tools()...)
	if work.schema != "" {
		s.ending = "When you are done, hand in your answer with " + submitTool + "."
		tools = append(tools, submission(work.schema))
	}
	s.talk = h.client(model).Start(
		model, tools,
		llm.System(skills.Text(work.skill)+fmt.Sprintf(note, names(tools), s.ending)), llm.User(work.task()),
	)
	return s
}

// submission returns the tool that hands in an answer.
func submission(schema string) llm.Tool {
	return llm.Tool{Name: submitTool, Description: "Hand in your answer. This ends the work.", Parameters: json.RawMessage(schema)}
}

// take carries out what the model asks for in one turn. It reports whether the
// work is done, or else what the model has to hear.
func (s *session) take(ctx context.Context, answer llm.Turn) (finished bool, problem string) {
	if len(answer.Calls) == 0 {
		finished, problem = s.work.finish(answer.Text)
		switch {
		case finished && !s.looked:
			return false, notLooked
		case finished:
			s.result.Summary = answer.Text
		}
		return finished, problem
	}
	looked := s.looked // the model sees the outputs only in its next turn
	room := min(maxTurnOutput, maxTalk-size(s.talk.Messages))
	for place, call := range answer.Calls { // each of them needs an output
		name := s.work.steps.name(lead, place)
		submits := s.work.schema != "" && call.Name == submitTool
		var output string
		switch {
		case submits && !s.looked:
			output, problem = refused+"nothing was read yet", notLooked
		case submits:
			err := s.work.accept(json.RawMessage(call.Arguments))
			if err == nil {
				s.work.steps.output(lead, name, accepted)
				return true, ""
			}
			output = refused + err.Error()
		case s.work.blind: // there is no workspace to reach, whatever the name
			output = failed + "there is no such tool"
		case room <= 0 && !changes(call.Name): // half a repair is worse than a long conversation
			output = noRoom
		case s.atlas.has(call.Name): // a map is not the project, so nothing was looked at
			output = s.atlas.do(ctx, call)
			s.work.used(lead, call, output)
			room -= len(output)
		case s.guides.has(call.Name): // the same holds for a guide
			output = s.guides.do(call)
			s.work.used(lead, call, output)
			room -= len(output)
		default:
			output = s.space.do(call)
			s.work.used(lead, call, output)
			room -= len(output)
			looked = looked || !strings.HasPrefix(output, failed)
			if changes(call.Name) {
				s.atlas.changed()
			}
		}
		s.work.steps.output(lead, name, output)
		s.talk.Messages = append(s.talk.Messages, llm.Output(call, output))
	}
	s.looked = looked
	return false, problem
}

// remind tells the model what is wrong, but not for ever.
func (s *session) remind(problem string) error {
	if problem == "" {
		return nil
	}
	if s.reminders++; s.reminders > maxReminders {
		return outOfTries(s.reminders, problem)
	}
	s.talk.Messages = append(s.talk.Messages, llm.User(problem))
	return nil
}

// limit asks the model to finish when a limit is near, and ends the work when
// one is reached. Every turn sends all earlier ones again, so the next one may
// cost more than the last.
func (s *session) limit(turn int, lastUSD float64) error {
	switch {
	case s.result.CostUSD >= s.work.budgetUSD:
		return outOfMoney(s.work.budgetUSD)
	case s.left > 1:
		s.left--
	case s.left == 1:
		return errOutOfTurns
	case turn >= maxTurns-closingTurns || s.result.CostUSD+2*lastUSD >= s.work.budgetUSD || size(s.talk.Messages) > maxTalk:
		s.left = closingTurns
		s.talk.Messages = append(s.talk.Messages, llm.User(closing+s.ending))
	}
	return nil
}

// finish looks at a message without calls. It is the end of the work, or else
// the model hears what is missing.
func (j job) finish(text string) (finished bool, problem string) {
	if j.schema == "" {
		if text != "" {
			return true, ""
		}
		return false, "Your last message was empty. If you are done, write it now. Otherwise go on."
	}
	// Some models write the answer down instead of handing it in.
	if start := strings.Index(text, "{"); start >= 0 {
		var answer json.RawMessage
		if json.NewDecoder(strings.NewReader(text[start:])).Decode(&answer) == nil && j.accept(answer) == nil {
			return true, ""
		}
	}
	return false, "Hand in your answer with " + submitTool + ". If you are not done, go on."
}

func size(messages []llm.Message) int {
	total := 0
	for _, message := range messages {
		total += len(message)
	}
	return total
}
