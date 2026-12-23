// Package llm talks to language models in OpenAI's chat format. LLM Gateway,
// most other providers and local servers such as llama.cpp understand it.
package llm

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/httpx"
	"github.com/yezz123/mendwire/internal/redact"
)

const (
	perMillion   = 1e6
	leastContext = 128_000 // tokens; the agent lets a conversation grow to 100,000
)

// Client sends requests to one provider.
type Client struct {
	http     *httpx.Client
	provider config.Provider
	key      string
}

// New returns a client. The key may be empty for a server that needs none.
func New(client *httpx.Client, provider config.Provider, key string) *Client {
	provider.URL = strings.TrimSuffix(provider.URL, "/")
	return &Client{http: client, provider: provider, key: key}
}

// Tool is a function that the model may call.
type Tool struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Parameters  json.RawMessage `json:"parameters"`
}

// Call is the model's wish to use a tool.
type Call struct {
	ID, Name string
	// Arguments are JSON, if the model kept to the format.
	Arguments string
}

// Message is one entry of a conversation: a text from Mendwire, or an earlier
// answer of the model, exactly as it came. Some models put signed notes into
// their answers and refuse to go on without them.
type Message = json.RawMessage

// System returns a message with instructions.
func System(text string) Message { return textMessage("system", text) }

// User returns a message with a question or data.
func User(text string) Message { return textMessage("user", text) }

func textMessage(role, text string) Message {
	return encode(map[string]string{"role": role, "content": text})
}

// Output returns what a tool found.
func Output(call Call, text string) Message {
	return encode(map[string]string{"role": "tool", "tool_call_id": call.ID, "content": text})
}

func encode(value any) json.RawMessage {
	encoded, err := json.Marshal(value)
	if err != nil { // texts always encode
		panic(err)
	}
	return encoded
}

// Turn is one answer of the model.
type Turn struct {
	// Message is nil when the provider sent no answer, or only a part of one.
	Message Message
	Text    string
	Calls   []Call
	// CostUSD is set also when the rest of the answer cannot be used.
	CostUSD float64
}

// Conversation is a series of requests that build on each other.
type Conversation struct {
	client *Client
	model  config.Model
	tools  []Tool
	header http.Header
	// Messages grows with each turn.
	Messages []Message
}

// Start prepares a conversation. Nothing is sent before Next.
func (c *Client) Start(model config.Model, tools []Tool, messages ...Message) *Conversation {
	header := c.header()
	// Gateways send requests with the same ID to the same provider, which then
	// charges less for what it has already read. The ID means nothing.
	header.Set("X-Session-Id", rand.Text())
	return &Conversation{client: c, model: model, tools: tools, header: header, Messages: messages}
}

func (c *Client) header() http.Header {
	header := http.Header{}
	if c.key != "" {
		header.Set("Authorization", "Bearer "+c.key)
	}
	return header
}

type function struct {
	Type     string `json:"type"`
	Function Tool   `json:"function"`
}

type reply struct {
	Choices []struct {
		Message json.RawMessage `json:"message"`
		Finish  string          `json:"finish_reason"`
		Error   json.RawMessage `json:"error"`
	} `json:"choices"`
	Usage struct {
		Input   float64  `json:"prompt_tokens"`
		Output  float64  `json:"completion_tokens"`
		Cost    *float64 `json:"cost"`
		Details any      `json:"cost_details"` // its form differs between providers
	} `json:"usage"`
	Error json.RawMessage `json:"error"`
}

// Next asks the model to go on, and adds its answer to the messages.
func (c *Conversation) Next(ctx context.Context) (Turn, error) {
	request := struct {
		Model    string     `json:"model"`
		Messages []Message  `json:"messages"`
		Tools    []function `json:"tools,omitempty"`
	}{Model: c.model.ID, Messages: c.Messages}
	for _, tool := range c.tools {
		request.Tools = append(request.Tools, function{"function", tool})
	}
	var answer reply
	_, err := c.client.http.JSON(ctx, httpx.Request{
		Method: http.MethodPost, URL: c.client.provider.URL + "/chat/completions", Header: c.header, Body: request, Repeatable: true,
	}, &answer)
	if err != nil {
		return Turn{}, err
	}
	var turn Turn
	turn.CostUSD, err = c.cost(answer) // a provider that fails may leave the cost out
	if len(answer.Choices) == 0 {
		return turn, fmt.Errorf("%s sent no answer%s", c.model, detail(answer.Error))
	}
	choice := answer.Choices[0]
	failure := cmp.Or(detail(choice.Error), detail(answer.Error))
	switch {
	case choice.Finish == "error" || failure != "":
		return turn, fmt.Errorf("%s stopped in the middle of its answer%s", c.model, failure)
	case err != nil:
		return turn, err
	}
	turn.Message = choice.Message
	refusal, err := turn.read()
	switch {
	case err != nil:
		return turn, fmt.Errorf("the answer of %s could not be read: %w", c.model, err)
	case refusal != "" || choice.Finish == "content_filter":
		return turn, fmt.Errorf("%s refused to answer%s", c.model, detail(encode(refusal)))
	case choice.Finish == "length" && len(turn.Calls) == 0:
		return turn, fmt.Errorf("the answer of %s was cut off", c.model)
	}
	c.Messages = append(c.Messages, turn.Message)
	return turn, nil
}

// detail returns what a provider says about a problem, ready to append.
func detail(raw json.RawMessage) string {
	var text string
	var object struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(raw, &text) != nil {
		_ = json.Unmarshal(raw, &object)
	}
	if text = redact.Text(cmp.Or(text, object.Message)); text == "" {
		return ""
	}
	if runes := []rune(text); len(runes) > 300 {
		text = string(runes[:300]) + "…"
	}
	return ": " + text
}

// ErrCost says that a cost limit cannot work.
var ErrCost = errors.New("the provider does not say what the model costs; add its price under providers in the configuration")

// Free reports whether the configuration says that a model costs nothing.
func Free(model config.Model) bool {
	price := model.Price()
	return price != nil && price.Input == 0 && price.Output == 0
}

// cost returns what the provider charges, or works it out from the configured
// price. The estimate ignores discounts, so it is rather too high.
func (c *Conversation) cost(answer reply) (float64, error) {
	usage, price := answer.Usage, c.model.Price()
	reported := usage.Cost != nil && *usage.Cost >= 0
	if reported {
		// With your own key, a gateway charges only a fee, which can be 0. The
		// provider behind it charges the rest.
		details, _ := usage.Details.(map[string]any)
		upstream, _ := details["upstream_inference_cost"].(float64)
		if charged := max(*usage.Cost, upstream); charged > 0 {
			return charged, nil
		}
	}
	switch {
	case price != nil && usage.Input+usage.Output > 0:
		return (usage.Input*price.Input + usage.Output*price.Output) / perMillion, nil
	case reported, Free(c.model):
		return 0, nil
	}
	return 0, fmt.Errorf("%s: %w", c.model, ErrCost)
}

// read takes the text and the calls out of the message. Providers differ in
// small things: a text can come in parts, and arguments as text or as JSON.
func (t *Turn) read() (refusal string, err error) {
	var message struct {
		Content json.RawMessage `json:"content"`
		Refusal string          `json:"refusal"`
		Calls   []struct {
			ID       string `json:"id"`
			Function struct {
				Name      string          `json:"name"`
				Arguments json.RawMessage `json:"arguments"`
			} `json:"function"`
		} `json:"tool_calls"`
	}
	if err := json.Unmarshal(t.Message, &message); err != nil {
		return "", err
	}
	var parts []struct {
		Text string `json:"text"`
	}
	if json.Unmarshal(message.Content, &t.Text) != nil && json.Unmarshal(message.Content, &parts) == nil {
		for _, part := range parts {
			t.Text += part.Text
		}
	}
	t.Text = strings.TrimSpace(t.Text)
	for _, call := range message.Calls {
		arguments := ""
		if json.Unmarshal(call.Function.Arguments, &arguments) != nil {
			arguments = string(call.Function.Arguments)
		}
		t.Calls = append(t.Calls, Call{call.ID, call.Function.Name, cmp.Or(strings.TrimSpace(arguments), "{}")})
	}
	return message.Refusal, nil
}

// Offer is a model that a provider offers.
type Offer struct {
	ID string
	// Input and Output are dollars per million tokens. They are negative when
	// the provider does not say.
	Input, Output float64
	// Context is how many tokens fit into one request, or 0.
	Context int
}

// Offers lists the models that can do the work: they write text and can use
// tools. A provider that says nothing about a model gets the benefit of the
// doubt.
func (c *Client) Offers(ctx context.Context, now time.Time) ([]Offer, error) {
	var list struct {
		Data []struct {
			ID         string   `json:"id"`
			Context    int      `json:"context_length"`
			Parameters []string `json:"supported_parameters"`
			Retired    string   `json:"deactivated_at"`
			Pricing    struct {
				Input  string `json:"prompt"`
				Output string `json:"completion"`
			} `json:"pricing"`
			Architecture struct {
				Output []string `json:"output_modalities"`
			} `json:"architecture"`
			Providers []struct {
				Tools bool `json:"tools"`
			} `json:"providers"`
		} `json:"data"`
	}
	if _, err := c.http.JSON(ctx, httpx.Request{URL: c.provider.URL + "/models", Header: c.header()}, &list); err != nil {
		return nil, err
	}
	var offers []Offer
	for _, model := range list.Data {
		// LLM Gateway lists the same parameters for every model, so what it says
		// about the providers behind it counts more.
		tools := len(model.Parameters) == 0 || slices.Contains(model.Parameters, "tools")
		if len(model.Providers) > 0 {
			tools = false
			for _, provider := range model.Providers {
				tools = tools || provider.Tools
			}
		}
		output := model.Architecture.Output
		text := len(output) == 0 || slices.Contains(output, "text") && !slices.Contains(output, "image")
		small := model.Context > 0 && model.Context < leastContext
		retired, err := time.Parse(time.RFC3339, model.Retired)
		if model.ID == "" || !tools || !text || small || err == nil && !retired.After(now) {
			continue
		}
		offers = append(offers, Offer{model.ID, price(model.Pricing.Input), price(model.Pricing.Output), model.Context})
	}
	slices.SortFunc(offers, func(a, b Offer) int { return strings.Compare(a.ID, b.ID) })
	return offers, nil
}

func price(perToken string) float64 {
	value, err := strconv.ParseFloat(perToken, 64)
	if err != nil || value < 0 {
		return -1
	}
	return value * perMillion
}
