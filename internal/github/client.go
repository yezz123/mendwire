// Package github is a small client for the parts of GitHub's REST API that
// Mendwire uses.
package github

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/yezz123/mendwire/internal/httpx"
)

const (
	defaultBaseURL = "https://api.github.com"
	apiVersion     = "2022-11-28"
	pageSize       = 100
	maxPages       = 100
)

// MaxTitle is how many characters the title of an issue or a pull request may
// have.
const MaxTitle = 256

// Client calls the API. The token may be empty for public data.
type Client struct {
	http    *httpx.Client
	baseURL string
	token   string
	find    Finder
	limit   int64 // of requests, when left is set
	left    *atomic.Int64
}

// Finder returns the token for the repositories of an owner, or "" when it has
// none for them.
type Finder func(ctx context.Context, owner string) (string, error)

// New returns a client. An empty baseURL means github.com.
func New(client *httpx.Client, baseURL, token string) *Client {
	if baseURL == "" {
		baseURL = defaultBaseURL
	}
	return &Client{http: client, baseURL: strings.TrimSuffix(baseURL, "/"), token: token}
}

// With returns a client that asks for a token each time it reads or changes a
// repository. Where there is none, it uses the token that it has.
func (c *Client) With(find Finder) *Client {
	changed := *c
	changed.find = find
	return &changed
}

// Limited returns a client that fails after some requests. A repository can have
// thousands of pull requests, and GitHub counts all requests of a token together.
func (c *Client) Limited(requests int64) *Client {
	changed := *c
	changed.limit, changed.left = requests, &atomic.Int64{}
	changed.left.Store(requests)
	return &changed
}

// tokenFor returns the token for a request.
func (c *Client) tokenFor(ctx context.Context, path string) (string, error) {
	rest, ofRepository := strings.CutPrefix(path, "/repos/")
	if c.find == nil || !ofRepository {
		return c.token, nil
	}
	owner, _, _ := strings.Cut(rest, "/")
	token, err := c.find(ctx, owner)
	return cmp.Or(token, c.token), err
}

func header(token string) http.Header {
	header := http.Header{
		"Accept":               {"application/vnd.github+json"},
		"X-Github-Api-Version": {apiVersion},
	}
	if token != "" {
		header.Set("Authorization", "Bearer "+token)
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
	_, err := c.send(ctx, method, path, query, body, out)
	return err
}

// send makes a request and returns the header of the answer.
func (c *Client) send(ctx context.Context, method, path string, query url.Values, body, out any) (http.Header, error) {
	if c.left != nil && c.left.Add(-1) < 0 {
		return nil, fmt.Errorf("this takes more than %d requests to GitHub", c.limit)
	}
	token, err := c.tokenFor(ctx, path)
	if err != nil {
		return nil, err
	}
	address := c.baseURL + path
	if len(query) > 0 {
		address += "?" + query.Encode()
	}
	request := httpx.Request{
		Method: method, URL: address, Header: header(token), Body: body,
		Repeatable: method != http.MethodPost, // setting or deleting something twice does no harm
	}
	answer, err := c.http.JSON(ctx, request, out)
	if err != nil && answer.Get("X-Ratelimit-Remaining") == "0" {
		if token == "" {
			return answer, fmt.Errorf("GitHub's limit for anonymous requests is used up; set GITHUB_TOKEN: %w", err)
		}
		return answer, fmt.Errorf("GitHub's rate limit is used up: %w", err)
	}
	return answer, err
}

// list reads every page of a collection, up to a limit that no real use reaches.
func list[T any](ctx context.Context, c *Client, path string, query url.Values) ([]T, error) {
	all, more, err := pages[T](ctx, c, path, query, maxPages)
	if more {
		return nil, fmt.Errorf("%s has more than %d pages", path, maxPages)
	}
	return all, err
}

// pages reads the first pages of a collection, and reports whether there are more.
func pages[T any](ctx context.Context, c *Client, path string, query url.Values, limit int) (all []T, more bool, err error) {
	page := url.Values{"per_page": {strconv.Itoa(pageSize)}}
	maps.Copy(page, query)
	for range limit {
		var items []T
		header, err := c.send(ctx, http.MethodGet, path, page, nil, &items)
		if err != nil {
			return nil, false, err
		}
		all = append(all, items...)
		if page, err = nextPage(header); page == nil || err != nil {
			return all, false, err
		}
	}
	return all, true, nil
}

var nextLink = regexp.MustCompile(`<([^<>]*)>; *rel="next"`)

// nextPage returns the query that leads to the next page, or nil after the last
// one. Counting pages does not work: GitHub refuses it after 1,000 issues.
func nextPage(header http.Header) (url.Values, error) {
	link := nextLink.FindStringSubmatch(header.Get("Link"))
	if link == nil {
		return nil, nil
	}
	next, err := url.Parse(link[1])
	if err != nil {
		return nil, fmt.Errorf("read the link to the next page: %w", err)
	}
	return next.Query(), nil
}
