package agent

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/journal"
	"github.com/yezz123/mendwire/internal/llm"
	"github.com/yezz123/mendwire/internal/memory"
	"github.com/yezz123/mendwire/internal/parallel"
	"github.com/yezz123/mendwire/internal/redact"
	"github.com/yezz123/mendwire/internal/steer"
)

const (
	// lead is the name of the agent that has the job. All others are its helpers.
	lead = "lead"
	// helpersShare is the part of the money and of the time that helpers may use,
	// so that the lead can still finish.
	helpersShare = 0.8
)

// team is Mendwire's side of a team. All agents share the money of the job.
type team struct {
	work     job
	space    *workspace
	guides   shelf
	lead     voice
	parallel int
	stop     context.CancelCauseFunc // ends the work, and says why
	started  time.Time
	timeout  time.Duration // for the whole work
	project  string        // its name or its folder, which the facts are kept under
	noFacts  string        // why the lead cannot add facts; empty when it can

	files sync.RWMutex                   // a change to the files waits until nobody reads them
	crash atomic.Pointer[parallel.Crash] // the first one in a goroutine of the team

	mu        sync.Mutex // for everything below
	helpers   voice      // who the helpers ask; it can become that of the lead
	changed   *sync.Cond // a request to the model ended, or the work
	members   map[string]*member
	result    Result
	running   int     // requests to the model
	largest   float64 // what the most expensive request cost
	lost      bool    // nobody knows what a request cost
	read      bool    // a tool has shown a part of the project
	looked    bool    // the lead has heard of it
	reminders int
	done      bool
	facts     []memory.Fact // what the lead noted for later runs
	record    *TeamRun      // what the trace gets; nil without one
}

// voice is a model and the way to it.
type voice struct {
	client *llm.Client
	model  config.Model
}

// member is one agent of a team.
type member struct {
	by    config.Model
	talk  *llm.Conversation
	turns int
	last  float64 // what its last request cost
	room  int     // characters that its tools may still return in this turn
	left  int     // how many turns are left with this one, once a limit is near
}

func newTeam(by voice, work job, root *os.Root, parallel int, stop context.CancelCauseFunc) *team {
	t := &team{
		work: work, space: &workspace{root: root, edit: work.edit}, lead: by, helpers: by,
		parallel: parallel, stop: stop, members: map[string]*member{}, read: work.shown, looked: work.shown,
	}
	t.changed = sync.NewCond(&t.mu)
	return t
}

// wake lets requests that wait look at the limits again.
func (t *team) wake() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.changed.Broadcast()
}

// stopWhenAsked ends the work when a person wants that. The requests that are on
// their way may still end, so that it is known what they cost.
func (t *team) stopWhenAsked(ctx context.Context) {
	select {
	case <-steer.Asked(ctx):
	case <-ctx.Done():
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for ctx.Err() == nil && t.running > 0 {
		t.changed.Wait()
	}
	t.stop(steer.ErrStopped)
}

func (t *team) answer(ctx context.Context, request teamRequest) teamReply {
	var reply teamReply
	switch request.Type {
	case "model":
		reply = t.think(ctx, request)
	case "tool":
		reply.Output = t.use(request)
	case "output":
		reply.Output = t.pass(request)
	case "remember":
		reply = t.remember(request)
	case "finish":
		reply = t.finish(request)
	default:
		reply.Error = fmt.Sprintf("there is no request of the type %q", request.Type)
	}
	if request.Type != "model" {
		t.work.steps.output(cmp.Or(request.Agent, lead), request.Call, cmp.Or(reply.Output, reply.Error, accepted))
	}
	reply.ID = request.ID
	return reply
}

// think asks the model for an agent's next turn.
func (t *team) think(ctx context.Context, request teamRequest) teamReply {
	t.work.steps.begin(request.Agent, request.From, request.Messages)
	m, err := t.admit(ctx, request)
	if err == nil {
		t.count(request)
		var answer llm.Turn
		if answer, err = t.work.next(ctx, request.Agent, m.talk); t.settle(ctx, m, answer, err) {
			return teamReply{Message: answer.Message}
		}
		err = meaning(err, answer, m.turns == 1)
		if errors.Is(err, ErrUnavailable) && t.replace(request.Agent, m) {
			return t.think(ctx, request)
		}
	}
	t.work.steps.stopped(request.Agent, err)
	if request.Agent == lead {
		t.stop(err) // nobody else can finish the work
	}
	return teamReply{Error: err.Error()}
}

// replace lets the model of the lead stand in for that of the helpers, which could
// not even answer the first request of one of them.
func (t *team) replace(agent string, m *member) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if agent == lead || m.by.String() == t.lead.model.String() {
		return false
	}
	t.helpers = t.lead
	delete(t.members, agent)
	return true
}

// count notes a request of the lead for the trace.
func (t *team) count(request teamRequest) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.record == nil || request.Agent != lead {
		return
	}
	if t.record.LeadTurns++; t.record.LeadTurns == 1 {
		t.record.FirstPrompt = prompt(request.Messages)
	}
}

// admit waits until the limits allow one more request. A request can cost as
// much as the most expensive one so far, and its cost is only known afterwards.
// So requests run side by side only as long as there is money for all of them.
func (t *team) admit(ctx context.Context, request teamRequest) (*member, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	m := t.members[request.Agent]
	if m == nil {
		by := t.helpers
		if request.Agent == lead {
			by = t.lead
		}
		m = &member{by: by.model, talk: by.client.Start(by.model, request.Tools)}
		t.members[request.Agent] = m
	}
	limit := t.work.budgetUSD
	if request.Agent != lead {
		limit *= helpersShare
	}
	full := func() bool {
		return t.running >= t.parallel || t.result.CostUSD+float64(t.running+1)*t.largest > limit
	}
	// After a stop nothing begins any more, and the context ends with the last request.
	for ctx.Err() == nil && (steer.WasAsked(ctx) || t.running > 0 && full()) {
		t.changed.Wait()
	}
	near := m.turns >= maxTurns-closingTurns || t.result.CostUSD+2*m.last >= limit || size(request.Messages) > maxTalk
	switch {
	case ctx.Err() != nil:
		return nil, context.Cause(ctx)
	case t.result.CostUSD >= limit:
		return nil, outOfMoney(limit)
	case request.Agent != lead && time.Since(t.started) >= share(t.timeout):
		return nil, outOfTime(share(t.timeout))
	case m.left == 1:
		return nil, errOutOfTurns
	case m.left > 1:
		m.left--
	case near && m.turns > 0:
		m.left = closingTurns
	}
	m.talk.Messages = request.Messages
	if m.left > 0 {
		m.talk.Messages = append(m.talk.Messages, llm.User(closing))
	}
	if request.Agent == lead {
		t.looked = t.read // the outputs are in its messages now
	}
	t.running++
	return m, nil
}

// share returns the part of the time that helpers may use.
func share(limit time.Duration) time.Duration {
	return time.Duration(float64(limit) * helpersShare)
}

// settle counts what a request cost, and reports whether the model answered.
func (t *team) settle(ctx context.Context, m *member, answer llm.Turn, err error) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	defer t.changed.Broadcast()
	t.running--
	t.result.CostUSD += answer.CostUSD
	t.largest = max(t.largest, answer.CostUSD)
	if err != nil && ctx.Err() != nil && !llm.Free(m.by) {
		t.lost = true
	}
	m.turns++
	m.last, m.room = answer.CostUSD, min(maxTurnOutput, maxTalk-size(m.talk.Messages))
	return err == nil
}

// use lets an agent use a tool for files, or read a guide.
func (t *team) use(request teamRequest) string {
	change := changes(request.Name)
	if t.room(request.Agent, 0) <= 0 && !change { // half a repair is worse than a long conversation
		return noRoom
	}
	call := llm.Call{Name: request.Name, Arguments: request.Arguments}
	if t.guides.has(request.Name) { // no look at the project
		output := t.guides.do(call)
		t.work.used(request.Agent, call, output)
		t.room(request.Agent, len(output))
		return output
	}
	if change {
		t.files.Lock()
		defer t.files.Unlock()
	} else {
		t.files.RLock()
		defer t.files.RUnlock()
	}
	output := t.space.do(call)
	t.work.used(request.Agent, call, output)
	t.room(request.Agent, len(output))
	if !strings.HasPrefix(output, failed) {
		t.mu.Lock()
		defer t.mu.Unlock()
		t.read = true
	}
	return output
}

// pass checks the output of a tool that the program runs itself, such as the
// report of a helper. It is no look at the project: a graph of the code can miss
// something, and a helper that looked used the tools for files.
func (t *team) pass(request teamRequest) string {
	if t.room(request.Agent, 0) <= 0 {
		return noRoom
	}
	text := redact.Text(strings.ToValidUTF8(request.Text, "?"))
	if len(text) > maxOutput {
		text = strings.ToValidUTF8(text[:maxOutput], "") + "\n[the rest was left out]"
	}
	t.room(request.Agent, len(text))
	t.work.notes.Tool(journal.Tool{Agent: request.Agent, Name: request.Tool, Characters: len(text), Failed: strings.HasPrefix(text, failed)})
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.record != nil && strings.HasPrefix(request.Tool, "graph_") {
		if strings.HasPrefix(request.Text, failed) {
			t.record.GraphFailures++
		} else {
			t.record.GraphMaps++
		}
	}
	return text
}

// room takes some of the room that an agent has in this turn, and returns what is
// left.
func (t *team) room(agent string, taken int) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	m := t.members[agent]
	if m == nil {
		return 0
	}
	m.room -= taken
	return m.room
}

// finish looks at the lead's answer in the same way as at that of a single agent.
func (t *team) finish(request teamRequest) teamReply {
	t.mu.Lock()
	defer t.mu.Unlock()
	submits := t.work.schema != "" && request.Arguments != ""
	var finished bool
	var problem string
	switch {
	case !submits:
		finished, problem = t.work.finish(request.Text)
	case t.looked:
		if err := t.work.accept(json.RawMessage(request.Arguments)); err != nil {
			return teamReply{Error: refused + err.Error()}
		}
		finished = true
	}
	if !t.looked && (finished || submits) {
		finished, problem = false, notLooked
	}
	if !finished {
		if t.reminders++; t.reminders > maxReminders {
			t.stop(outOfTries(t.reminders, problem))
		}
		return teamReply{Error: problem}
	}
	t.done, t.result.Summary = true, strings.TrimSpace(request.Text)
	time.AfterFunc(teamGoodbye, func() { t.stop(errTeamGone) })
	return teamReply{}
}
