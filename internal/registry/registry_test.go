package registry

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/yezz123/mendwire/internal/httpx"
)

func TestDigest(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.EscapedPath() {
		case "/v2/repositories/library/node/tags/26.15.1":
			_, _ = w.Write([]byte(`{"name":"26.15.1","digest":"sha256:node"}`))
		case "/v2/repositories/bitnami/redis/tags/8.0":
			_, _ = w.Write([]byte(`{"name":"8.0","digest":"sha256:redis"}`))
		case "/v2/repositories/library/node/tags/a%2Fb":
			_, _ = w.Write([]byte(`{"name":"a/b"}`))
		case "/v2/repositories/library/node/tags/broken":
			_, _ = w.Write([]byte("<html>"))
		case "/v2/repositories/library/node/tags/denied":
			w.WriteHeader(http.StatusForbidden)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	hub := NewHub(httpx.New("mendwire/test"), server.URL)

	tests := []struct {
		name, image, tag string
		digest           string
		exists, failed   bool
	}{
		{"an official image", "node", "26.15.1", "sha256:node", true, false},
		{"an image with a namespace", "bitnami/redis", "8.0", "sha256:redis", true, false},
		{"a tag without a digest", "node", "a/b", "", true, false},
		{"a tag that does not exist", "node", "99", "", false, false},
		{"a refusal", "node", "denied", "", false, true},
		{"an answer that is not JSON", "node", "broken", "", false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			digest, exists, err := hub.Digest(t.Context(), tt.image, tt.tag)
			if digest != tt.digest || exists != tt.exists || (err != nil) != tt.failed {
				t.Errorf("digest %q, exists %t, error %v", digest, exists, err)
			}
		})
	}
}
