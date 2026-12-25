package agent

import (
	"bytes"
	"cmp"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/llm"
)

// claudeLines reads what Claude Code writes while it works, one JSON object on each
// line, and shows it to a person. The last object is the same reply that Claude Code
// writes when nobody looks.
//
// A turn comes in several lines, and the output of its first tool can be there before
// its second tool is. So a turn is only shown when the next one begins.
type claudeLines struct {
	steps *steps
	model string
	reply []byte

	rest    []byte
	heard   []llm.Message // what the model got since its last turn
	since   time.Time     // when it had all of that
	open    string        // the message that Claude Code receives now
	id      string        // the message that the next three are about
	blocks  []block
	outputs []block // of its tools
	usage   llm.Usage
}

// block is a part of a message in Anthropic's format.
type block struct {
	Type     string          `json:"type"`
	Text     string          `json:"text"`
	Thinking string          `json:"thinking"`
	ID       string          `json:"id"`
	Name     string          `json:"name"`
	Input    json.RawMessage `json:"input"`
	ToolUse  string          `json:"tool_use_id"`
	Content  json.RawMessage `json:"content"`
	IsError  bool            `json:"is_error"`

	at time.Time // when it came
}

// claudeLine is what matters of a line.
type claudeLine struct {
	Type    string `json:"type"`
	Parent  string `json:"parent_tool_use_id"`
	Message struct {
		ID      string          `json:"id"`
		Content json.RawMessage `json:"content"`
		Usage   struct {
			Input   int `json:"input_tokens"` // without the two below
			Cached  int `json:"cache_read_input_tokens"`
			Created int `json:"cache_creation_input_tokens"`
		} `json:"usage"` // its output is not counted yet
	} `json:"message"`
	Event struct {
		Type    string `json:"type"`
		Message struct {
			ID string `json:"id"`
		} `json:"message"`
		Usage struct {
			Output int `json:"output_tokens"`
		} `json:"usage"`
	} `json:"event"`
}

func newClaudeLines(steps *steps, model, instructions, task string) *claudeLines {
	heard := []llm.Message{llm.System(instructions), llm.User(task)}
	steps.begin(lead, origin{}, heard)
	return &claudeLines{steps: steps, model: model, heard: heard, since: time.Now()}
}

// Write takes the output as it comes. It never fails, so it cannot stop Claude Code.
func (c *claudeLines) Write(data []byte) (int, error) {
	c.rest = append(c.rest, data...)
	for {
		line, rest, found := bytes.Cut(c.rest, []byte("\n"))
		if !found {
			return len(data), nil
		}
		c.read(line)
		c.rest = rest
	}
}

// end returns the reply after the last line.
func (c *claudeLines) end() []byte {
	c.read(c.rest)
	c.rest = nil
	c.show()
	return c.reply
}

func (c *claudeLines) read(written []byte) {
	var line claudeLine
	if len(bytes.TrimSpace(written)) == 0 || json.Unmarshal(written, &line) != nil || line.Parent != "" {
		return
	}
	var blocks []block
	_ = json.Unmarshal(line.Message.Content, &blocks)
	for i := range blocks {
		blocks[i].at = time.Now()
	}
	switch line.Type {
	case "result", "":
		c.reply = bytes.Clone(written)
	case "assistant":
		if line.Message.ID != c.id {
			c.show()
		}
		used := line.Message.Usage
		c.id, c.blocks = line.Message.ID, append(c.blocks, blocks...)
		c.usage.Input, c.usage.Cached, c.usage.Saved = used.Input+used.Cached+used.Created, used.Cached, used.Created
	case "user":
		c.outputs = append(c.outputs, blocks...)
	case "stream_event":
		switch line.Event.Type {
		case "message_start":
			c.open = line.Event.Message.ID
		case "message_delta":
			if c.open == c.id {
				c.usage.Output = line.Event.Usage.Output
			}
		}
	}
}

// show shows a turn and its tools, with the times when they really took place.
func (c *claudeLines) show() {
	if len(c.blocks) == 0 {
		return
	}
	type object = map[string]any
	var texts, thoughts []string
	var used []object
	var tools []block
	answer := llm.Turn{Usage: c.usage}
	for _, block := range c.blocks {
		switch block.Type {
		case "text":
			texts = append(texts, block.Text)
		case "thinking":
			thoughts = append(thoughts, block.Thinking)
		case "tool_use":
			tools = append(tools, block)
			arguments := cmp.Or(string(block.Input), "{}")
			answer.Calls = append(answer.Calls, llm.Call{ID: block.ID, Name: block.Name, Arguments: arguments})
			used = append(used, object{"id": block.ID, "type": "function", "function": object{"name": block.Name, "arguments": arguments}})
		}
	}
	answer.Text = strings.TrimSpace(strings.Join(texts, "\n"))
	answer.Message, _ = json.Marshal(object{"role": "assistant", "content": answer.Text, "reasoning": strings.TrimSpace(strings.Join(thoughts, "\n")), "tool_calls": used})
	ended := c.blocks[len(c.blocks)-1].at
	c.steps.ask(lead, c.model, c.heard, c.since)
	c.steps.until(lead, ended)
	c.steps.answered(lead, answer, nil)

	c.heard, c.since = nil, ended
	for _, output := range c.outputs {
		place := slices.IndexFunc(tools, func(tool block) bool { return tool.ID == output.ToolUse })
		if output.Type != "tool_result" || place < 0 {
			continue
		}
		text := words(output.Content)
		c.heard = append(c.heard, llm.Output(answer.Calls[place], text))
		if output.at.After(c.since) {
			c.since = output.at
		}
		if output.IsError {
			text = failed + text
		}
		name := c.steps.name(lead, place)
		c.steps.took(lead, name, tools[place].at, output.at)
		c.steps.output(lead, name, text)
	}
	c.blocks, c.outputs, c.usage = nil, nil, llm.Usage{}
}
