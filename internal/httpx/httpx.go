// Package httpx is a small JSON-over-HTTP client with bounded retries, bounded
// response sizes and errors that never contain credentials.
package httpx

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/redact"
)

const (
	defaultTimeout  = 30 * time.Second
	defaultAttempts = 4
	maxResponseSize = 64 << 20
	maxRetryDelay   = 30 * time.Second
	maxErrorMessage = 300
)

var errTooLarge = fmt.Errorf("larger than %d bytes", maxResponseSize)

// Client sends JSON requests. Create one with New.
type Client struct {
	http      *http.Client
	userAgent string
	attempts  int
	// wait is replaced in tests so that retries do not sleep.
	wait func(context.Context, time.Duration) error
}

// New returns a client that identifies itself with the given user agent.
func New(userAgent string) *Client {
	return &Client{
		http:      &http.Client{Timeout: defaultTimeout},
		userAgent: userAgent,
		attempts:  defaultAttempts,
		wait:      sleep,
	}
}

// WithTimeout returns a copy that waits longer or shorter for each response.
func (c *Client) WithTimeout(timeout time.Duration) *Client {
	changed, inner := *c, *c.http
	inner.Timeout = timeout
	changed.http = &inner
	return &changed
}

// WithoutRedirects returns a copy that takes a redirect for a failure. On the way to
// another host, Go only leaves out the usual headers with a key, and not X-Api-Key.
func (c *Client) WithoutRedirects() *Client {
	changed, inner := *c, *c.http
	inner.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	changed.http = &inner
	return &changed
}

// Request describes one call.
type Request struct {
	Method string // defaults to GET
	URL    string
	Header http.Header
	// Body is encoded as JSON when it is not nil.
	Body any
	// Content is sent as it is by Bytes. The header says what it is.
	Content []byte
	// Secrets are hidden when the server repeats them, like the Authorization.
	Secrets []string
	// Repeatable marks a request that is safe to send twice, such as a query, or
	// a change that sets a value. GET and HEAD requests always are.
	Repeatable bool
}

// StatusError reports a response outside the 2xx range.
type StatusError struct {
	Method  string
	URL     string
	Code    int
	Message string
}

// Error implements error.
func (e *StatusError) Error() string {
	text := fmt.Sprintf("%s %s: %d %s", e.Method, e.URL, e.Code, http.StatusText(e.Code))
	if e.Message != "" {
		text += ": " + e.Message
	}
	return text
}

// HasStatus reports whether err is a StatusError with one of the codes.
func HasStatus(err error, codes ...int) bool {
	status, ok := errors.AsType[*StatusError](err)
	return ok && slices.Contains(codes, status.Code)
}

// JSON sends the request and decodes a successful response into out, which may
// be nil. It returns the response headers.
func (c *Client) JSON(ctx context.Context, request Request, out any) (http.Header, error) {
	var payload []byte
	if request.Body != nil {
		encoded, err := json.Marshal(request.Body)
		if err != nil {
			return nil, fmt.Errorf("encode request: %w", err)
		}
		payload = encoded
	}
	header, body, err := c.do(ctx, request, payload)
	if err != nil || out == nil {
		return header, err
	}
	if err := json.Unmarshal(body, out); err != nil {
		return header, fmt.Errorf("decode response from %s: %w", publicURL(request.URL), err)
	}
	return header, nil
}

// Bytes sends the request and returns the body of a successful response, for
// what is not JSON.
func (c *Client) Bytes(ctx context.Context, request Request) ([]byte, error) {
	_, body, err := c.do(ctx, request, request.Content)
	return body, err
}

// do sends the request, and repeats it when the failure is worth repeating.
func (c *Client) do(ctx context.Context, request Request, payload []byte) (http.Header, []byte, error) {
	if request.Method == "" {
		request.Method = http.MethodGet
	}
	address, err := url.Parse(request.URL)
	if err != nil || address.Host == "" || address.Scheme != "http" && address.Scheme != "https" {
		return nil, nil, errors.New("the address is not a valid HTTP URL") // quoting it could show a password
	}
	for attempt := 1; ; attempt++ {
		header, body, err := c.send(ctx, request, payload)
		if err == nil {
			return header, body, nil
		}
		delay, retry := retryDelay(request, header, err, attempt)
		if !retry || attempt >= c.attempts || ctx.Err() != nil {
			return header, nil, err
		}
		if err := c.wait(ctx, delay); err != nil {
			return header, nil, err
		}
	}
}

func (c *Client) send(ctx context.Context, request Request, payload []byte) (http.Header, []byte, error) {
	message, err := http.NewRequestWithContext(ctx, request.Method, request.URL, bytes.NewReader(payload))
	if err != nil {
		return nil, nil, fmt.Errorf("build request: %w", err)
	}
	maps.Copy(message.Header, request.Header)
	message.Header.Set("User-Agent", c.userAgent)
	if message.Header.Get("Accept") == "" {
		message.Header.Set("Accept", "application/json")
	}
	if payload != nil && message.Header.Get("Content-Type") == "" {
		message.Header.Set("Content-Type", "application/json")
	}

	response, err := c.http.Do(message)
	if err != nil {
		if urlError, ok := errors.AsType[*url.Error](err); ok {
			err = urlError.Err // the wrapper repeats the full URL
		}
		return nil, nil, fmt.Errorf("%s %s: %w", request.Method, publicURL(request.URL), err)
	}
	defer response.Body.Close()

	body, err := io.ReadAll(io.LimitReader(response.Body, maxResponseSize+1))
	if err != nil {
		return response.Header, nil, fmt.Errorf("read response from %s: %w", publicURL(request.URL), err)
	}
	if len(body) > maxResponseSize {
		return response.Header, nil, fmt.Errorf("response from %s is %w", publicURL(request.URL), errTooLarge)
	}
	if response.StatusCode < 200 || response.StatusCode > 299 {
		return response.Header, nil, &StatusError{
			Method:  request.Method,
			URL:     publicURL(request.URL),
			Code:    response.StatusCode,
			Message: errorMessage(body, slices.Concat(request.Secrets, []string{credential(request.Header)})...),
		}
	}
	return response.Header, body, nil
}

// retryDelay decides whether a failure is worth repeating, and how long to wait.
func retryDelay(request Request, header http.Header, err error, attempt int) (time.Duration, bool) {
	if errors.Is(err, errTooLarge) {
		return 0, false // the next one would be as large
	}
	repeatable := request.Repeatable || request.Method == http.MethodGet || request.Method == http.MethodHead
	if status, ok := errors.AsType[*StatusError](err); ok {
		switch {
		case status.Code == http.StatusTooManyRequests:
			repeatable = true // the server did not process the request
		case status.Code == http.StatusForbidden && header.Get("Retry-After") != "":
			repeatable = true // GitHub's secondary rate limit
		case status.Code < 500:
			return 0, false
		}
	}
	if !repeatable {
		return 0, false
	}
	if seconds, err := strconv.Atoi(header.Get("Retry-After")); err == nil && seconds >= 0 {
		delay := time.Duration(seconds) * time.Second
		return delay, delay <= maxRetryDelay
	}
	backoff := time.Duration(1<<attempt) * 250 * time.Millisecond
	return backoff + rand.N(backoff/2), true //nolint:gosec // jitter is not a secret
}

// credential returns what a request signs in with, or "".
func credential(header http.Header) string {
	_, key, _ := strings.Cut(header.Get("Authorization"), " ")
	return key
}

// errorMessage extracts the "message" field most APIs use, or the one inside
// "error" that model providers use. GitHub lists in "errors" what is wrong with
// a request. Some repeat the key that they refuse. The text is shortened so that
// an HTML error page cannot flood a log.
func errorMessage(body []byte, keys ...string) string {
	var decoded struct {
		Message string `json:"message"`
		Error   any    `json:"error"`
		Errors  any    `json:"errors"` // other services use other shapes
	}
	if json.Unmarshal(body, &decoded) != nil {
		return ""
	}
	message := cmp.Or(decoded.Message, errorText(decoded.Error))
	if list, _ := decoded.Errors.([]any); len(list) > 0 {
		message = strings.Trim(message+": "+errorText(list[0]), ": ")
	}
	for _, key := range keys { // before cutting, which could split one
		message = redact.Key(message, key)
	}
	if len(message) > maxErrorMessage {
		return strings.ToValidUTF8(message[:maxErrorMessage], "") + "…"
	}
	return message
}

// errorText reads an error that is a text, or an object with a "message".
// Instead of a message, GitHub may name a "field" and a "code".
func errorText(value any) string {
	object, ok := value.(map[string]any)
	if !ok {
		text, _ := value.(string)
		return text
	}
	message, _ := object["message"].(string)
	field, _ := object["field"].(string)
	code, _ := object["code"].(string)
	return cmp.Or(message, strings.TrimSpace(field+" "+code))
}

// publicURL drops the query and user info, where credentials tend to hide.
func publicURL(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return "(invalid URL)"
	}
	parsed.RawQuery, parsed.User, parsed.Fragment = "", nil, ""
	return parsed.String()
}

func sleep(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
