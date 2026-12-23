// Package github is a small client for the parts of GitHub's REST API that
// Mendwire uses.
package github

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/yezz123/mendwire/internal/httpx"
)

const (
	defaultBaseURL = "https://api.github.com"
	apiVersion     = "2022-11-28"
	pageSize       = 100
	maxPages       = 20
)

// Client calls the API. The token may be empty for public data.
type Client struct {
	http    *httpx.Client
	baseURL string
	token   string
}

// New returns a client. An empty baseURL means github.com.
func New(client *httpx.Client, baseURL, token string) *Client {
	if baseURL == "" {
		baseURL = defaultBaseURL
	}
	return &Client{http: client, baseURL: strings.TrimSuffix(baseURL, "/"), token: token}
}

// HasToken reports whether requests are authenticated.
func (c *Client) HasToken() bool { return c.token != "" }

func (c *Client) header() http.Header {
	header := http.Header{
		"Accept":               {"application/vnd.github+json"},
		"X-Github-Api-Version": {apiVersion},
	}
	if c.token != "" {
		header.Set("Authorization", "Bearer "+c.token)
	}
	return header
}

// graphql sends a request to GitHub's other API. Some changes only work there.
func (c *Client) graphql(ctx context.Context, query string, input, out any) error {
	response := struct {
		Data   any `json:"data"`
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}{Data: out}
	request := map[string]any{"query": query, "variables": map[string]any{"input": input}}
	if err := c.call(ctx, http.MethodPost, "/graphql", nil, request, &response); err != nil {
		return err
	}
	if len(response.Errors) > 0 {
		return errors.New(response.Errors[0].Message)
	}
	return nil
}

func (c *Client) call(ctx context.Context, method, path string, query url.Values, body, out any) error {
	address := c.baseURL + path
	if len(query) > 0 {
		address += "?" + query.Encode()
	}
	request := httpx.Request{
		Method: method, URL: address, Header: c.header(), Body: body,
		Repeatable: method != http.MethodPost, // setting or deleting something twice does no harm
	}
	responseHeader, err := c.http.JSON(ctx, request, out)
	if err != nil && responseHeader.Get("X-Ratelimit-Remaining") == "0" {
		if c.token == "" {
			return fmt.Errorf("GitHub's limit for anonymous requests is used up; set GITHUB_TOKEN: %w", err)
		}
		return fmt.Errorf("GitHub's rate limit is used up: %w", err)
	}
	return err
}

// list reads every page of a collection, up to a limit that no real use reaches.
func list[T any](ctx context.Context, c *Client, path string, query url.Values) ([]T, error) {
	var all []T
	for page := 1; page <= maxPages; page++ {
		values := url.Values{"per_page": {strconv.Itoa(pageSize)}, "page": {strconv.Itoa(page)}}
		maps.Copy(values, query)
		var items []T
		if err := c.call(ctx, http.MethodGet, path, values, nil, &items); err != nil {
			return nil, err
		}
		all = append(all, items...)
		if len(items) < pageSize {
			return all, nil
		}
	}
	return nil, fmt.Errorf("%s has more than %d pages", path, maxPages)
}
