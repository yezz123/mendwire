package config

import (
	"strings"
	"testing"
)

const providers = `
version: 1
providers:
  - name: local
    url: http://127.0.0.1:8080/v1
    prices: [{model: org/small, input: 0, output: 0}]
  - name: llmgateway
    url: https://gateway.example.com/v1
    key: COMPANY_GATEWAY_KEY
`

func TestFindModel(t *testing.T) {
	t.Parallel()
	own, err := Parse("mendwire.yml", []byte(providers))
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		config             Config
		name, id, url, key string
		priced             bool
	}{
		{Default(), "claude-sonnet-5-6", "claude-sonnet-5-6", "", "", false},
		{Default(), "anthropic/claude-sonnet-5-6", "claude-sonnet-5-6", "", "", false},
		{Default(), "llmgateway/glm-5.4", "glm-5.4", "https://api.llmgateway.io/v1", "LLM_GATEWAY_API_KEY", false},
		{own, "llmgateway/openai/gpt-6", "openai/gpt-6", "https://gateway.example.com/v1", "COMPANY_GATEWAY_KEY", false},
		{own, "local/org/small", "org/small", "http://127.0.0.1:8080/v1", "", true},
	} {
		got, err := tt.config.FindModel(tt.name)
		if err != nil || got.ID != tt.id || got.Provider.URL != tt.url || got.Provider.Key != tt.key || (got.Price() != nil) != tt.priced {
			t.Errorf("%s: %+v, %v", tt.name, got, err)
		}
		if want := strings.TrimPrefix(tt.name, "anthropic/"); got.String() != want {
			t.Errorf("%s is called %s", tt.name, got)
		}
	}
	for name, want := range map[string]string{
		"": "is required", "glm-5.4": "llmgateway/glm-5.4", "llmgateway/": "names no model", "acme/gpt": "known are anthropic, llmgateway",
	} {
		if _, err := Default().FindModel(name); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", name, err, want)
		}
	}
}

func TestProvidersRejectMistakes(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]string{
		"name: anthropic, url: 'https://x.dev/v1'":                                        "is taken",
		"name: My Gateway, url: 'https://x.dev/v1'":                                       "small letters",
		"name: x, url: 'http://x.dev/v1'":                                                 "https://",
		"name: x, url: 'http://169.254.169.254/v1'":                                       "https://",
		"name: x, url: 'https://user:pw@x.dev/v1'":                                        "no password",
		"name: x, url: 'https://x.dev/v1', key: GITHUB_TOKEN":                             "ends in _KEY",
		"name: x, url: 'https://x.dev/v1', key: sk-123":                                   "ends in _KEY",
		"name: x, url: 'https://x.dev/v1', prices: [{model: m, input: -1}]":               "cannot be negative",
		"name: x, url: 'https://x.dev/v1'}, {name: x, url: 'https://y.dev/v1'":            "listed twice",
		"name: x, url: 'https://x.dev/v1'}]\ntriage: {mode: watch, model: y/m}\nwatch: [": "unknown provider",
	} {
		closing := "}]\n"
		if strings.HasSuffix(text, "[") {
			closing = "]\n"
		}
		if _, err := Parse("mendwire.yml", []byte("version: 1\nproviders: [{"+text+closing)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", text, err, want)
		}
	}
}
