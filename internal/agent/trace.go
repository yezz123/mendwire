package agent

import (
	"encoding/json"
	"strings"
	"sync"

	"github.com/yezz123/mendwire/internal/llm"
)

// Trace collects what the teams of a host did, so that an eval can look at it.
// Its zero value is ready, and it may be shared by several runs at once.
type Trace struct {
	mu   sync.Mutex
	runs []TeamRun
}

// TeamRun is what one team did. An agent alone that has a map of the code counts
// as one too, but only says how often the map answered.
type TeamRun struct {
	Project string
	// LeadTurns is how often the lead asked the model for its next turn.
	LeadTurns int
	// FirstPrompt is the text of the lead's first request to the model.
	FirstPrompt string
	// GraphMaps counts the outputs of the graph tools that drew a map, and
	// GraphFailures those that said what went wrong.
	GraphMaps, GraphFailures int
	// Kept holds the texts of the facts that were saved for later runs.
	// MemoryErrors are the lines that the program wrote about an index of the facts
	// that did not work.
	Kept, MemoryErrors []string
}

// Runs returns what ran, the first one first.
func (t *Trace) Runs() []TeamRun {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]TeamRun(nil), t.runs...)
}

// add keeps the record of one team.
func (t *Trace) add(run TeamRun) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.runs = append(t.runs, run)
}

// prompt joins the texts of the messages. A message with parts gives the text of
// each part.
func prompt(messages []llm.Message) string {
	var texts []string
	for _, message := range messages {
		var content struct {
			Content json.RawMessage `json:"content"`
		}
		if json.Unmarshal(message, &content) != nil {
			continue
		}
		var text string
		var parts []struct {
			Text string `json:"text"`
		}
		switch {
		case json.Unmarshal(content.Content, &text) == nil:
			texts = append(texts, text)
		case json.Unmarshal(content.Content, &parts) == nil:
			for _, part := range parts {
				texts = append(texts, part.Text)
			}
		}
	}
	return strings.Join(texts, "\n\n")
}
