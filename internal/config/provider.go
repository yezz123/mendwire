package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// Anthropic is the provider of the models that Claude Code runs. A model
// without a provider in its name belongs to it.
const Anthropic = "anthropic"

// builtIn lists the providers that need no entry in the configuration. An entry
// with the same name replaces one, for example for a gateway of your own.
var builtIn = []Provider{
	{Name: "llmgateway", URL: "https://api.llmgateway.io/v1", Key: "LLM_GATEWAY_API_KEY"},
}

// Provider is a service or a local server that runs models and understands
// OpenAI's chat format.
type Provider struct {
	Name string `yaml:"name"`
	// URL is where the format starts, usually with /v1 at the end.
	URL string `yaml:"url"`
	// Key names the environment variable that holds the API key. It is empty
	// for a server that needs none.
	Key string `yaml:"key"`
	// Prices are needed for models whose costs the provider does not report,
	// because without them no cost limit would work.
	Prices []Price `yaml:"prices"`
}

// Price is what a model costs, in dollars per million tokens.
type Price struct {
	Model  string  `yaml:"model"`
	Input  float64 `yaml:"input"`
	Output float64 `yaml:"output"`
}

// Model is a model and who runs it.
type Model struct {
	Provider Provider
	ID       string
}

// String returns the name that the configuration uses.
func (m Model) String() string {
	if m.Provider.Name == Anthropic {
		return m.ID
	}
	return m.Provider.Name + "/" + m.ID
}

// WorksAlone says why a model from Anthropic cannot be in a team of agents.
func WorksAlone(name string) error {
	return fmt.Errorf("%s runs in Claude Code, which works alone; a team needs a model with its provider, for example llmgateway/%s", name, name)
}

// Price returns the price from the configuration, or nil.
func (m Model) Price() *Price {
	index := slices.IndexFunc(m.Provider.Prices, func(p Price) bool { return p.Model == m.ID })
	if index < 0 {
		return nil
	}
	return &m.Provider.Prices[index]
}

// AllProviders returns the providers besides Anthropic, sorted by name.
func (c Config) AllProviders() []Provider {
	all := slices.Clone(c.Providers)
	for _, provider := range builtIn {
		if !slices.ContainsFunc(all, func(p Provider) bool { return p.Name == provider.Name }) {
			all = append(all, provider)
		}
	}
	slices.SortFunc(all, func(a, b Provider) int { return strings.Compare(a.Name, b.Name) })
	return all
}

// FindModel reads a name such as "claude-sonnet-5-6" or "llmgateway/glm-5.4".
// What follows the first slash is the provider's own name for the model.
func (c Config) FindModel(name string) (Model, error) {
	provider, id, found := strings.Cut(name, "/")
	switch {
	case name == "":
		return Model{}, errors.New("is required")
	case !found && !strings.Contains(name, "claude"):
		return Model{}, fmt.Errorf("%q does not say who runs it; write provider/model, for example llmgateway/%s", name, name)
	case !found:
		return Model{Provider{Name: Anthropic}, name}, nil
	case id == "":
		return Model{}, fmt.Errorf("%q names no model after the slash", name)
	case provider == Anthropic:
		return Model{Provider{Name: Anthropic}, id}, nil
	}
	all := c.AllProviders()
	index := slices.IndexFunc(all, func(p Provider) bool { return p.Name == provider })
	if index < 0 {
		known := []string{Anthropic}
		for _, p := range all {
			known = append(known, p.Name)
		}
		return Model{}, fmt.Errorf("%q has the unknown provider %q; known are %s, and you can add more under providers", name, provider, strings.Join(known, ", "))
	}
	return Model{all[index], id}, nil
}

var (
	providerPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	// keyPattern keeps a mistake from sending another secret, such as
	// GITHUB_TOKEN, to a provider.
	keyPattern = regexp.MustCompile(`^[A-Z][A-Z0-9_]*_KEY$`)
)

func (c Config) checkProviders(p *problems) {
	seen := map[string]bool{}
	for i, provider := range c.Providers {
		p.check(providerPattern.MatchString(provider.Name), "providers[%d]: name may only have small letters, digits and hyphens, not %q", i, provider.Name)
		p.check(provider.Name != Anthropic, "providers[%d]: the name %s is taken", i, Anthropic)
		p.check(!seen[provider.Name], "providers[%d]: %s is listed twice", i, provider.Name)
		seen[provider.Name] = true
		p.check(safeURL(provider.URL), "providers[%d]: url must start with https://, or with http:// for this computer, and have no password or query", i)
		p.check(provider.Key == "" || keyPattern.MatchString(provider.Key), "providers[%d]: key is the name of an environment variable that ends in _KEY, not the key itself", i)
		for j, price := range provider.Prices {
			p.check(price.Model != "", "providers[%d].prices[%d]: model is required", i, j)
			p.check(price.Input >= 0 && price.Output >= 0, "providers[%d].prices[%d]: a price cannot be negative", i, j)
		}
	}
}

// safeURL reports whether keys and code can be sent to an address.
func safeURL(value string) bool {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return false
	}
	host := parsed.Hostname()
	ip := net.ParseIP(host)
	return parsed.Scheme == "https" || parsed.Scheme == "http" && (host == "localhost" || ip != nil && ip.IsLoopback())
}
