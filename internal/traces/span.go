package traces

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/yezz123/mendwire/internal/redact"
)

// Kind says what a step is. The values are those of LangSmith.
type Kind string

// The kinds of steps.
const (
	Work  Kind = "chain" // a question, an agent, or a check
	Model Kind = "llm"   // one turn of a model
	Tool  Kind = "tool"
)

// These are names from OpenTelemetry's rules for language models, and two that many
// services know.
//
//nolint:gosec // these tokens are what a model reads and writes, and no secrets
const (
	Given       = "input.value"
	CameOut     = "output.value"
	Read        = "gen_ai.input.messages"
	Wrote       = "gen_ai.output.messages"
	ModelName   = "gen_ai.request.model"
	ToolName    = "gen_ai.tool.name"
	TokensIn    = "gen_ai.usage.input_tokens"
	TokensKnown = "gen_ai.usage.cache_read.input_tokens"
	TokensSaved = "gen_ai.usage.cache_write.input_tokens"
	TokensOut   = "gen_ai.usage.output_tokens"

	operation = "gen_ai.operation.name"
	kindName  = "langsmith.span.kind"
	noteName  = "langsmith.metadata."
)

const (
	maxText  = 32_000  // bytes of one text
	maxTree  = 8 << 20 // bytes of all texts in a tree
	maxSpans = 5_000   // in a tree
	maxName  = 120     // bytes
	noRoom   = "[left out, because too much was sent about this question already]"
	stillOn  = "it was not finished when the work ended"
	overflow = "steps_left_out"
)

// tree is everything about one question or change. It is sent as a whole when its
// first span ends, because a service drops a step whose parent never comes.
type tree struct {
	sender *Sender
	id     [16]byte

	mu    sync.Mutex // for what follows, and all spans
	spans []*Span    // a parent comes before its children
	size  int
	left  int // how many spans had no room
	done  bool
}

// Span is one step.
type Span struct {
	tree       *tree
	id, parent [8]byte
	name       string
	start, end time.Time
	until      time.Time // when it ended, if End comes later than that
	attributes []attribute
	problem    string
}

type attribute struct {
	name  string
	value any // a string, a bool, an int64 or a float64
}

type (
	senderKey struct{}
	spanKey   struct{}
)

// With lets the work that gets the context send its steps.
func With(ctx context.Context, sender *Sender) context.Context {
	if sender == nil {
		return ctx
	}
	return context.WithValue(ctx, senderKey{}, sender)
}

// Begin starts a step below the one in the context, or else the first one about a
// repository. It returns nil when nothing about the repository may be sent.
func Begin(ctx context.Context, repository, name string) (context.Context, *Span) {
	span, _ := ctx.Value(spanKey{}).(*Span)
	if span != nil {
		span = span.Child(Work, name)
	} else {
		sender, _ := ctx.Value(senderKey{}).(*Sender)
		if sender == nil || !sender.wants(repository) {
			return ctx, nil
		}
		t := &tree{sender: sender}
		_, _ = rand.Read(t.id[:])
		span = t.add(Work, name, [8]byte{})
		span.Note("repository", repository)
	}
	return context.WithValue(ctx, spanKey{}, span), span
}

// Child starts a step below this one.
func (s *Span) Child(kind Kind, name string) *Span {
	if s == nil {
		return nil
	}
	return s.tree.add(kind, name, s.id)
}

func (t *tree) add(kind Kind, name string, parent [8]byte) *Span {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.done {
		return nil
	}
	if len(t.spans) >= maxSpans {
		t.left++
		return nil
	}
	name, _ = cut(t.clean(name), maxName)
	span := &Span{tree: t, parent: parent, name: name, start: time.Now(), attributes: []attribute{{kindName, string(kind)}}}
	_, _ = rand.Read(span.id[:])
	if kind == Model {
		span.attributes = append(span.attributes, attribute{operation, "chat"})
	}
	t.spans = append(t.spans, span)
	return span
}

// Set adds something to a step: a text, a number, or anything that JSON can hold.
func (s *Span) Set(name string, value any) {
	if s == nil {
		return
	}
	s.tree.mu.Lock()
	defer s.tree.mu.Unlock()
	if s.tree.done {
		return
	}
	switch known := value.(type) {
	case string:
		value = s.tree.text(known)
	case int:
		value = int64(known)
	case bool, float64:
	default:
		value = s.tree.object(known)
	}
	s.attributes = append(s.attributes, attribute{name, value})
}

// Since moves the start of a step back, for one that is only known when it is over.
func (s *Span) Since(start time.Time) {
	if s == nil {
		return
	}
	s.tree.mu.Lock()
	defer s.tree.mu.Unlock()
	s.start = start
}

// Until says when a step ended that is only shown later. End still has to follow.
func (s *Span) Until(end time.Time) {
	if s == nil {
		return
	}
	s.tree.mu.Lock()
	defer s.tree.mu.Unlock()
	s.until = end
}

// Note adds something that a person can filter by.
func (s *Span) Note(name string, value any) { s.Set(noteName+name, value) }

// End ends a step, with the problem if there was one. Only the first end counts. The
// end of the first step of all sends everything.
func (s *Span) End(problem error) {
	if s == nil {
		return
	}
	t := s.tree
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.done || !s.end.IsZero() {
		return
	}
	s.finish(problem)
	if s != t.spans[0] {
		return
	}
	for _, span := range t.spans {
		if span.end.IsZero() {
			span.finish(errors.New(stillOn))
		}
	}
	if t.left > 0 {
		s.attributes = append(s.attributes, attribute{noteName + overflow, int64(t.left)})
	}
	t.done = true
	t.sender.send(t.spans)
}

func (s *Span) finish(problem error) {
	s.end = s.until
	if s.end.IsZero() {
		s.end = time.Now()
	}
	if problem != nil {
		s.problem, _ = cut(s.tree.clean(problem.Error()), maxText)
	}
}

// clean hides credentials. It comes before each cut, because a part of a key does not
// look like one.
func (t *tree) clean(text string) string {
	for _, secret := range t.sender.secrets {
		text = redact.Key(text, secret)
	}
	return redact.Text(strings.ToValidUTF8(text, "?"))
}

// text makes a text ready to be sent.
func (t *tree) text(text string) string {
	if t.size >= maxTree {
		return noRoom
	}
	text, missing := cut(t.clean(text), maxText)
	if missing > 0 {
		text += fmt.Sprintf("\n[%d more bytes were left out]", missing)
	}
	t.size += len(text)
	return text
}

// cut shortens a text, and says how many bytes that left out.
func cut(text string, most int) (string, int) {
	if len(text) <= most {
		return text, 0
	}
	end := most
	for end > 0 && !utf8.RuneStart(text[end]) {
		end--
	}
	return text[:end], len(text) - end
}

// object turns a value into JSON. Each text in it is made ready on its own: in JSON,
// a letter of an escape such as \n can stand before a key, which then looks like a
// part of a longer word.
func (t *tree) object(value any) string {
	encoded, err := json.Marshal(value)
	if err != nil {
		return "[this could not be written down]"
	}
	var plain any
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.UseNumber()
	if decoder.Decode(&plain) != nil {
		return "[this could not be written down]"
	}
	var out strings.Builder
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	if encoder.Encode(t.each(plain)) != nil {
		return "[this could not be written down]"
	}
	return strings.TrimSpace(out.String())
}

// each makes all texts in a decoded value ready.
func (t *tree) each(value any) any {
	switch known := value.(type) {
	case string:
		return t.text(known)
	case []any:
		for i := range known {
			known[i] = t.each(known[i])
		}
	case map[string]any:
		ready := make(map[string]any, len(known))
		for name, inner := range known {
			ready[t.clean(name)] = t.each(inner)
		}
		return ready
	}
	return value
}
