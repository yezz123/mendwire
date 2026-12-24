package llm

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/httpx"
)

const leastContext = 128_000 // tokens; the agent lets a conversation grow to 100,000

// Offer is a model that a provider offers.
type Offer struct {
	ID string
	// Input and Output are dollars per million tokens. They are negative when
	// the provider does not say.
	Input, Output float64
	// Context is how many tokens fit into one request, or 0.
	Context int
}

// Offers lists the models that can do the work.
func (c *Client) Offers(ctx context.Context, now time.Time) ([]Offer, error) {
	var list struct {
		Data []listed `json:"data"`
	}
	if _, err := c.http.JSON(ctx, httpx.Request{URL: c.provider.URL + "/models", Header: c.header()}, &list); err != nil {
		return nil, err
	}
	var offers []Offer
	for _, model := range list.Data {
		if model.works(now) {
			offers = append(offers, Offer{model.ID, price(model.Pricing.Input), price(model.Pricing.Output), model.Context})
		}
	}
	slices.SortFunc(offers, func(a, b Offer) int { return strings.Compare(a.ID, b.ID) })
	return offers, nil
}

// listed is a model as a provider describes it.
type listed struct {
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
	Hosts []host `json:"providers"`
}

// host is one of the services that run a model behind a gateway.
type host struct {
	Tools bool `json:"tools"`
}

// works reports whether a model can do the work: it writes text, can use tools
// and has room for a whole conversation. What the provider does not say counts
// for the model.
func (m listed) works(now time.Time) bool {
	if retired, err := time.Parse(time.RFC3339, m.Retired); err == nil && !retired.After(now) {
		return false
	}
	if m.Context > 0 && m.Context < leastContext {
		return false
	}
	return m.ID != "" && m.writesText() && m.usesTools()
}

func (m listed) writesText() bool {
	output := m.Architecture.Output
	return len(output) == 0 || slices.Contains(output, "text") && !slices.Contains(output, "image")
}

// usesTools believes the hosts first, because LLM Gateway lists the same
// parameters for every model.
func (m listed) usesTools() bool {
	if len(m.Hosts) > 0 {
		return slices.ContainsFunc(m.Hosts, func(h host) bool { return h.Tools })
	}
	return len(m.Parameters) == 0 || slices.Contains(m.Parameters, "tools")
}

func price(perToken string) float64 {
	value, err := strconv.ParseFloat(perToken, 64)
	if err != nil || value < 0 {
		return -1
	}
	return value * perMillion
}
