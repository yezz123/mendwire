package cli

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestModels(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/models":
		case "/dear/v1/chat/completions":
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"Let me think."}}],"usage":{"cost":1}}`))
			return
		default:
			http.Error(w, `{"error":{"message":"The key is wrong"}}`, http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"data":[{"id":"big-1","context_length":1048576,"pricing":{"prompt":"0.0000012","completion":"0.000004"}},{"id":"small-2","context_length":131072}]}`))
	}))
	t.Cleanup(server.Close)
	own := settings(t, "version: 1\nproviders:\n  - {name: llmgateway, url: '"+server.URL+"/v1', key: LLM_GATEWAY_API_KEY}\n"+
		"  - {name: local, url: '"+server.URL+"/v1', prices: [{model: small-2, input: 0.045, output: 0}]}\n")
	dear := settings(t, "version: 1\nproviders: [{name: dear, url: '"+server.URL+"/dear/v1'}]\n")
	for name, tt := range map[string]struct {
		args        []string
		want        int
		text, other string
	}{
		"all":            {[]string{"models", "-c", own}, ExitOK, "4 models.", ""},
		"a price":        {[]string{"models", "-c", own}, ExitOK, "llmgateway/big-1    $1.20   $4.00   1M", ""},
		"my own price":   {[]string{"models", "-c", own}, ExitOK, "local/small-2       $0.045  $0.00   131k", ""},
		"unknown price":  {[]string{"models", "-c", own}, ExitOK, "llmgateway/small-2  ?       ?       131k", ""},
		"a search":       {[]string{"models", "-c", own, "BIG"}, ExitOK, "2 models.", "small-2"},
		"one model":      {[]string{"models", "-c", own, "local/b"}, ExitOK, "\n1 model.", "small-2"},
		"one provider":   {[]string{"models", "-c", own, "--provider", "local"}, ExitOK, "2 models.", "llmgateway/"},
		"wrong provider": {[]string{"models", "-c", own, "--provider", "x"}, ExitError, `no provider "x"`, ""},
		"no match":       {[]string{"models", "-c", own, "gpt"}, ExitError, `no model that can do the work has "gpt"`, "MODEL"},
		"no key":         {[]string{"models", "test", "llmgateway/big-1"}, ExitError, "LLM_GATEWAY_API_KEY is not set", ""},
		"a wrong key":    {[]string{"models", "test", "-c", own, "local/big-1"}, ExitError, "The key is wrong", ""},
		"a bad model":    {[]string{"models", "test", "-c", own, "local/big-1"}, ExitError, "do not use local/big-1 for triage or changing code", ""},
		"no money":       {[]string{"models", "test", "-c", own, "local/big-1", "--max-cost", "0"}, ExitError, "the cost limit of $0.00 is too low: a test needs at least $0.80", "broken"},
		"a dear model":   {[]string{"models", "test", "-c", dear, "dear/m", "--max-cost", "2"}, ExitError, "questions were not asked, because the cost limit was reached", "do not use"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			text := newApp(t).do(tt.want, tt.args...)
			if !strings.Contains(text, tt.text) || tt.other != "" && strings.Contains(text, tt.other) {
				t.Errorf("want %q and not %q in:\n%s", tt.text, tt.other, text)
			}
		})
	}
}

// What these commands print often ends up in a log or in a chat.
func TestModelsHideTheKey(t *testing.T) {
	t.Parallel()
	const key = "the-key-of-acme"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"error":{"message":"Wrong key `+key+`"}}`, http.StatusUnauthorized)
	}))
	t.Cleanup(server.Close)
	own := settings(t, "version: 1\nproviders: [{name: acme, url: '"+server.URL+"', key: ACME_KEY}]\n")
	for _, args := range [][]string{{"models", "-c", own, "--provider", "acme"}, {"models", "test", "-c", own, "acme/m"}} {
		app := newApp(t)
		app.Getenv = environment(map[string]string{"ACME_KEY": key})
		if text := app.do(ExitError, args...); !strings.Contains(text, "Wrong key [removed]") || strings.Contains(text, key) {
			t.Errorf("%v:\n%s", args, text)
		}
	}
}
