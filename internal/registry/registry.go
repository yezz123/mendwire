// Package registry looks up image tags on Docker Hub.
package registry

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"github.com/yezz123/mendwire/internal/httpx"
)

const hubURL = "https://hub.docker.com"

// Hub reads public tag information.
type Hub struct {
	http    *httpx.Client
	baseURL string
}

// NewHub returns a client. An empty baseURL means the public service.
func NewHub(client *httpx.Client, baseURL string) *Hub {
	if baseURL == "" {
		baseURL = hubURL
	}
	return &Hub{http: client, baseURL: baseURL}
}

// Digest returns the digest of a tag, or false when the tag does not exist.
// Official images are named without a namespace, as in "node".
func (h *Hub) Digest(ctx context.Context, image, tag string) (string, bool, error) {
	if !strings.Contains(image, "/") {
		image = "library/" + image
	}
	var answer struct {
		Digest string `json:"digest"`
	}
	address := h.baseURL + "/v2/repositories/" + image + "/tags/" + url.PathEscape(tag)
	_, err := h.http.JSON(ctx, httpx.Request{URL: address}, &answer)
	if httpx.HasStatus(err, http.StatusNotFound) {
		return "", false, nil
	}
	return answer.Digest, err == nil, err
}
