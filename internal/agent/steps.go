package agent

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/yezz123/mendwire/internal/llm"
	"github.com/yezz123/mendwire/internal/traces"
)

// steps shows a person what the agents of one job do. It can be nil, and then shows
// nothing. It only looks on: no agent hears of it, and no limit depends on it.
type steps struct {
	job *traces.Span

	mu     sync.Mutex
	agents map[string]*shown
}

// shown is what a person sees of one agent.
type shown struct {
	from  origin
	work  *traces.Span // what it does for one request
	turn  *traces.Span // the one that the model works on
	turns int          // in which the model answered
	calls []*traces.Span
	last  string // the text of its last turn
}

// origin is the use of a tool with which one agent gave work to another. The lead has
// none.
type origin struct {
	Agent string `json:"agent"`
	Call  string `json:"call"`
}

// newSteps returns nil when nobody looks.
func newSteps(job *traces.Span) *steps {
	if job == nil {
		return nil
	}
	return &steps{job: job, agents: map[string]*shown{}}
}

// begin shows that an agent works on a request, unless it already does.
func (s *steps) begin(name string, from origin, messages []llm.Message) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	agent := s.agents[name]
	switch {
	case agent == nil:
		agent = &shown{}
		s.agents[name] = agent
	case agent.from == from:
		return
	}
	above := s.job
	if creator := s.agents[from.Agent]; creator != nil {
		if call := creator.call(from.Call); call != nil {
			above = call
		}
	}
	agent.from, agent.work = from, above.Child(traces.Work, name)
	if asked := lastOf(messages, "user"); asked != "" {
		agent.work.Set(traces.Given, asked)
	}
}

// name returns the name for a use of a tool in an agent's last turn.
func (s *steps) name(agent string, place int) string {
	if s == nil {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return fmt.Sprintf("%d.%d", s.agents[agent].turns-1, place)
}

// call finds a use of a tool in the agent's last turn. The program names it with the
// number of the turn and its place there, such as "2.0".
func (a *shown) call(name string) *traces.Span {
	turn, place, _ := strings.Cut(name, ".")
	index, err := strconv.Atoi(place)
	if err != nil || turn != strconv.Itoa(a.turns-1) || index < 0 || index >= len(a.calls) {
		return nil
	}
	return a.calls[index]
}

// ask shows a request to the model, and when it was sent. Only what is new in the
// conversation goes in.
func (s *steps) ask(name, model string, messages []llm.Message, sent time.Time) {
	if s == nil {
		return
	}
	s.mu.Lock()
	known := s.agents[name] != nil
	s.mu.Unlock()
	if !known { // an agent alone
		s.begin(name, origin{}, messages)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	agent := s.agents[name]
	if !known {
		agent.work.Since(sent)
	}
	heard := news(messages)
	// The program answers some calls itself, such as one with a wrong form.
	var outputs []string
	for _, message := range heard {
		if message.Role == "tool" {
			outputs = append(outputs, message.text())
		}
	}
	for i := range agent.calls {
		if len(outputs) == len(agent.calls) {
			s.close(name, agent, i, outputs[i])
		}
	}
	turn := agent.work.Child(traces.Model, fmt.Sprintf("%s: turn %d", name, agent.turns+1))
	turn.Since(sent)
	turn.Set(traces.ModelName, model)
	var read []any
	for _, message := range heard {
		read = append(read, message.shown())
	}
	turn.Set(traces.Read, read)
	agent.turn = turn
}

// answered shows what the model wrote.
func (s *steps) answered(name string, answer llm.Turn, problem error) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	agent := s.agents[name]
	turn := agent.turn
	agent.turn = nil
	turn.Set(traces.TokensIn, answer.Usage.Input)
	turn.Set(traces.TokensKnown, answer.Usage.Cached)
	if answer.Usage.Saved > 0 {
		turn.Set(traces.TokensSaved, answer.Usage.Saved)
	}
	turn.Set(traces.TokensOut, answer.Usage.Output)
	if answer.CostUSD > 0 { // Claude Code only tells the cost of the whole job
		turn.Note("cost_usd", answer.CostUSD)
	}
	if answer.Message != nil {
		var message spoken
		_ = json.Unmarshal(answer.Message, &message)
		turn.Set(traces.Wrote, []any{message.shown()})
	}
	turn.End(problem)
	if problem != nil {
		return
	}
	agent.turns++
	agent.last, agent.calls = answer.Text, nil
	for _, call := range answer.Calls {
		use := agent.work.Child(traces.Tool, call.Name)
		use.Set(traces.ToolName, call.Name)
		use.Set(traces.Given, arguments(call.Arguments))
		agent.calls = append(agent.calls, use)
	}
}

// until says when an agent's turn ended, if it is shown later than that.
func (s *steps) until(name string, end time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.agents[name].turn.Until(end)
}

// took says the same about the use of a tool.
func (s *steps) took(name, call string, start, end time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	use := s.agents[name].call(call)
	use.Since(start)
	use.Until(end)
}

// output shows what came out of a tool.
func (s *steps) output(name, call, text string) {
	if s == nil || call == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	agent := s.agents[name]
	if agent == nil {
		return
	}
	if use := agent.call(call); use != nil {
		_, place, _ := strings.Cut(call, ".")
		index, _ := strconv.Atoi(place)
		s.close(name, agent, index, text)
	}
}

// close ends the use of a tool, and the work that others did for it.
func (s *steps) close(name string, agent *shown, place int, text string) {
	use := agent.calls[place]
	if use == nil {
		return
	}
	agent.calls[place] = nil
	from := origin{name, fmt.Sprintf("%d.%d", agent.turns-1, place)}
	for _, other := range s.agents {
		if other.from == from {
			other.finish(nil)
		}
	}
	use.Set(traces.CameOut, text)
	var problem error
	if why, broken := strings.CutPrefix(text, failed); broken {
		problem = errors.New(why)
	}
	use.End(problem)
}

// finish ends what an agent did for one request.
func (a *shown) finish(problem error) {
	if a.last != "" {
		a.work.Set(traces.CameOut, a.last)
	}
	a.work.End(problem)
	a.work = nil
}

// stopped shows that Mendwire let an agent go no further, and why.
func (s *steps) stopped(name string, problem error) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if agent := s.agents[name]; agent != nil {
		agent.finish(problem)
	}
}

// end shows how the job ended. What is still open ended with it.
func (s *steps) end(result Result, answer json.RawMessage, problem error) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, agent := range s.agents {
		for _, use := range agent.calls {
			use.End(problem)
		}
		agent.calls = nil
		agent.turn.End(problem)
		agent.finish(problem)
	}
	if answer != nil {
		s.job.Set(traces.CameOut, answer)
	} else {
		s.job.Set(traces.CameOut, result.Summary)
	}
	s.job.Note("cost_usd", result.CostUSD)
	s.job.End(problem)
}

// spoken is a message in OpenAI's format, with the names that providers have for the
// thoughts of a model. Those that keep them to themselves send none, or a sealed text.
type spoken struct {
	Role             string          `json:"role"`
	Content          json.RawMessage `json:"content"`
	CallID           string          `json:"tool_call_id"`
	Reasoning        json.RawMessage `json:"reasoning"`
	ReasoningContent json.RawMessage `json:"reasoning_content"`
	ReasoningDetails []struct {
		Text    string `json:"text"`
		Summary string `json:"summary"`
	} `json:"reasoning_details"`
	Calls []struct {
		ID       string `json:"id"`
		Function struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		} `json:"function"`
	} `json:"tool_calls"`
}

func (m spoken) text() string { return words(m.Content) }

// thoughts returns what the provider shows of how the model came to its answer.
func (m spoken) thoughts() string {
	if text := cmp.Or(words(m.Reasoning), words(m.ReasoningContent)); text != "" {
		return text
	}
	var parts []string
	for _, detail := range m.ReasoningDetails {
		if text := cmp.Or(detail.Text, detail.Summary); text != "" {
			parts = append(parts, text)
		}
	}
	return strings.Join(parts, "\n")
}

// shown returns the message in the form of OpenTelemetry's rules.
func (m spoken) shown() any {
	type object = map[string]any
	parts := []any{}
	if m.Role == "tool" {
		parts = append(parts, object{"type": "tool_call_response", "id": m.CallID, "response": m.text()})
		return object{"role": m.Role, "parts": parts}
	}
	if text := m.thoughts(); text != "" {
		parts = append(parts, object{"type": "reasoning", "content": text})
	}
	if text := m.text(); text != "" {
		parts = append(parts, object{"type": "text", "content": text})
	}
	for _, call := range m.Calls {
		var written string
		if json.Unmarshal(call.Function.Arguments, &written) != nil {
			written = string(call.Function.Arguments)
		}
		parts = append(parts, object{"type": "tool_call", "id": call.ID, "name": call.Function.Name, "arguments": arguments(written)})
	}
	return object{"role": cmp.Or(m.Role, "assistant"), "parts": parts}
}

// words returns a text that can come in parts, or "".
func words(content json.RawMessage) string {
	var whole string
	var parts []struct {
		Text string `json:"text"`
	}
	if json.Unmarshal(content, &whole) == nil {
		return strings.TrimSpace(whole)
	}
	_ = json.Unmarshal(content, &parts)
	var text strings.Builder
	for _, part := range parts {
		text.WriteString(part.Text)
	}
	return strings.TrimSpace(text.String())
}

// arguments reads what a model wants from a tool, so that each text in it is cleaned
// on its own.
func arguments(written string) any {
	var value any
	if json.Unmarshal([]byte(written), &value) != nil {
		return written
	}
	return value
}

// news returns the messages after the model's last answer.
func news(messages []llm.Message) []spoken {
	var heard []spoken
	for _, message := range messages {
		var read spoken
		_ = json.Unmarshal(message, &read)
		if read.Role == "assistant" {
			heard = nil
			continue
		}
		heard = append(heard, read)
	}
	return heard
}

// lastOf returns the last text of one side.
func lastOf(messages []llm.Message, role string) string {
	for _, message := range slices.Backward(news(messages)) {
		if message.Role == role {
			return message.text()
		}
	}
	return ""
}
