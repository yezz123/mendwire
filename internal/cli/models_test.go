package cli

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestModels(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/models" {
			http.Error(w, `{"error":{"message":"The key is wrong"}}`, http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"data":[{"id":"big-1","context_length":1048576,"pricing":{"prompt":"0.0000012","completion":"0.000004"}},{"id":"small-2","context_length":131072}]}`))
	}))
	t.Cleanup(server.Close)
	own := filepath.Join(project(t, map[string]string{
		"mendwire.yml": "version: 1\nproviders:\n  - {name: llmgateway, url: '" + server.URL + "/v1', key: LLM_GATEWAY_API_KEY}\n" +
			"  - {name: local, url: '" + server.URL + "/v1', prices: [{model: small-2, input: 0.045, output: 0}]}\n",
	}), "mendwire.yml")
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
		"one provider":   {[]string{"models", "-c", own, "--provider", "local"}, ExitOK, "2 models.", "llmgateway/"},
		"wrong provider": {[]string{"models", "-c", own, "--provider", "x"}, ExitError, `no provider "x"`, ""},
		"no match":       {[]string{"models", "-c", own, "gpt"}, ExitError, `no model has "gpt"`, "MODEL"},
		"no key":         {[]string{"models", "test", "llmgateway/big-1"}, ExitError, "LLM_GATEWAY_API_KEY is not set", ""},
		"a wrong key":    {[]string{"models", "test", "-c", own, "local/big-1"}, ExitError, "The key is wrong", ""},
		"a bad model":    {[]string{"models", "test", "-c", own, "local/big-1"}, ExitError, "do not use local/big-1 for triage or changing code", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var stdout, stderr bytes.Buffer
			app := newApp(t, &stdout, &stderr)
			app.Getenv = func(string) string { return "" }
			got := app.Run(t.Context(), tt.args)
			text := stdout.String() + stderr.String()
			if got != tt.want || !strings.Contains(text, tt.text) || tt.other != "" && strings.Contains(text, tt.other) {
				t.Errorf("exit %d, want %d with %q and without %q in:\n%s", got, tt.want, tt.text, tt.other, text)
			}
		})
	}
}
