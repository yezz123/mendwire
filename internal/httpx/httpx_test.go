package httpx

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func newTestClient() *Client {
	client := New("mendwire/test")
	client.wait = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	return client
}

func TestJSONRetriesOnlyWhatIsSafe(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		request Request
		status  int
		calls   int32
	}{
		{"get after server error", Request{}, http.StatusBadGateway, defaultAttempts},
		{"query after server error", Request{Method: http.MethodPost, Repeatable: true}, http.StatusBadGateway, defaultAttempts},
		{"write after server error", Request{Method: http.MethodPost}, http.StatusBadGateway, 1},
		{"write after rate limit", Request{Method: http.MethodPost}, http.StatusTooManyRequests, defaultAttempts},
		{"client error", Request{}, http.StatusNotFound, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(`{"message":"no"}`))
			}))
			defer server.Close()
			tt.request.URL = server.URL
			_, err := newTestClient().JSON(t.Context(), tt.request, nil)
			if !HasStatus(err, tt.status) {
				t.Errorf("error = %v, want status %d", err, tt.status)
			}
			if got := calls.Load(); got != tt.calls {
				t.Errorf("server saw %d calls, want %d", got, tt.calls)
			}
		})
	}
}

func TestJSONRecoversAfterFailure(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if r.Header.Get("User-Agent") != "mendwire/test" {
			t.Errorf("User-Agent = %q", r.Header.Get("User-Agent"))
		}
		_, _ = w.Write([]byte(`{"name":"ok"}`))
	}))
	defer server.Close()
	var out struct{ Name string }
	if _, err := newTestClient().JSON(t.Context(), Request{URL: server.URL}, &out); err != nil {
		t.Fatal(err)
	}
	if out.Name != "ok" {
		t.Errorf("decoded %+v", out)
	}
}

func TestJSONSendsTheBody(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if string(body) != `{"name":"left-pad"}` || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Accept") != "application/json" {
			t.Errorf("body %s, headers %v", body, r.Header)
		}
		_, _ = w.Write([]byte(`{"name":`))
	}))
	defer server.Close()
	var out struct{ Name string }
	request := Request{Method: http.MethodPost, URL: server.URL, Body: map[string]string{"name": "left-pad"}}
	if _, err := newTestClient().JSON(t.Context(), request, &out); err == nil || !strings.Contains(err.Error(), "decode response") {
		t.Errorf("half an answer gave %v", err)
	}
}

func TestRetryDelay(t *testing.T) {
	t.Parallel()
	status := func(code int) error { return &StatusError{Code: code} }
	const least, most = 500 * time.Millisecond, 750 * time.Millisecond // of the first wait
	for _, tt := range []struct {
		name, method string
		err          error
		retryAfter   string
		least, most  time.Duration // 0 when the request is not sent again
	}{
		{"a rate limit says when it ends", http.MethodPost, status(http.StatusTooManyRequests), "7", 7 * time.Second, 7 * time.Second},
		{"a rate limit lasts too long", http.MethodGet, status(http.StatusTooManyRequests), "31", 0, 0},
		{"a rate limit names a date", http.MethodGet, status(http.StatusTooManyRequests), "Wed, 23 Dec 2026 10:00:00 GMT", least, most},
		{"GitHub's secondary limit", http.MethodPost, status(http.StatusForbidden), "1", time.Second, time.Second},
		{"forbidden", http.MethodGet, status(http.StatusForbidden), "", 0, 0},
		{"a query loses the connection", http.MethodGet, errors.New("reset"), "", least, most},
		{"a change loses the connection", http.MethodPost, errors.New("reset"), "", 0, 0},
	} {
		header := http.Header{"Retry-After": {tt.retryAfter}}
		delay, retry := retryDelay(Request{Method: tt.method}, header, tt.err, 1)
		if retry != (tt.most > 0) || retry && (delay < tt.least || delay > tt.most) {
			t.Errorf("%s: wait %v, retry %t", tt.name, delay, retry)
		}
	}
}

// transport answers requests without a network.
type transport func(*http.Request) (*http.Response, error)

func (t transport) RoundTrip(request *http.Request) (*http.Response, error) { return t(request) }

func TestRetriesWaitUntilTheyAreStopped(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		client, calls := New("test"), 0
		client.http.Transport = transport(func(*http.Request) (*http.Response, error) {
			calls++
			return nil, errors.New("reset")
		})
		started := time.Now()
		if _, err := client.JSON(t.Context(), Request{URL: "https://mendwire.test"}, nil); err == nil || calls != defaultAttempts || time.Since(started) < 3*time.Second {
			t.Errorf("error %v after %d calls in %v", err, calls, time.Since(started))
		}

		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		started = time.Now()
		if _, err := client.JSON(ctx, Request{URL: "https://mendwire.test"}, nil); !errors.Is(err, context.DeadlineExceeded) || time.Since(started) != time.Second {
			t.Errorf("error %v after %v", err, time.Since(started))
		}
	})
}

// zeros is an answer that does not end.
type zeros struct{}

func (zeros) Read(buffer []byte) (int, error) {
	clear(buffer)
	return len(buffer), nil
}

func TestLargeAnswersAreReadOnce(t *testing.T) {
	t.Parallel()
	client, calls := newTestClient(), 0
	client.http.Transport = transport(func(*http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(zeros{})}, nil
	})
	if _, err := client.Bytes(t.Context(), Request{URL: "https://mendwire.test"}); err == nil || calls != 1 {
		t.Errorf("error %v after %d downloads, want 1", err, calls)
	}
}

func TestJSONReportsAnEmptyAnswer(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	var out struct{ Name string }
	if _, err := newTestClient().JSON(t.Context(), Request{URL: server.URL}, &out); err == nil {
		t.Error("an empty answer counts as a result")
	}
	if _, err := newTestClient().JSON(t.Context(), Request{URL: server.URL}, nil); err != nil {
		t.Errorf("nobody asked for a result: %v", err)
	}
}

func TestBytes(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/missing" {
			http.NotFound(w, r)
			return
		}
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte{0x1f, 0x8b})
	}))
	defer server.Close()
	body, err := newTestClient().Bytes(t.Context(), Request{URL: server.URL})
	if err != nil || !bytes.Equal(body, []byte{0x1f, 0x8b}) {
		t.Errorf("body %v, err %v", body, err)
	}
	if _, err := newTestClient().Bytes(t.Context(), Request{URL: server.URL + "/missing"}); err == nil {
		t.Error("a failed download returned no error")
	}
}

func TestErrorsHideCredentials(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	address := strings.Replace(server.URL, "http://", "http://user:hunter2@", 1) + "/path?token=hunter2"
	_, err := newTestClient().JSON(t.Context(), Request{URL: address}, nil)
	if err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("error = %v", err)
	}
	server.Close()
	if _, err = newTestClient().JSON(t.Context(), Request{URL: address}, nil); err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("connection error = %v", err)
	}
	for _, broken := range []string{
		"https://user:hunter2@exa mple.com/v1", "https://example.com/%zz?token=hunter2",
		"https://user:hunter2/x@example.com/v1", // a password with a slash looks like a port
		"user:hunter2@example.com/v1", "https:user:hunter2@example.com/v1", "https:///user:hunter2@example.com/v1",
	} {
		client := newTestClient()
		client.wait = func(context.Context, time.Duration) error {
			t.Errorf("%s: sent again, although it can never work", broken)
			return nil
		}
		if _, err := client.JSON(t.Context(), Request{URL: broken}, nil); err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("broken address: %v", err)
		}
	}
}

// Some providers of models repeat the key that they refuse.
func TestErrorsHideTheKeyOfTheRequest(t *testing.T) {
	t.Parallel()
	const key = "the-key-of-acme" // not one of the kinds that redact knows
	for _, before := range []string{"Wrong key: ", strings.Repeat("a", 290) + " "} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, `{"error":{"message":"`+before+key+`"}}`, http.StatusUnauthorized)
		}))
		_, err := newTestClient().JSON(t.Context(), Request{URL: server.URL, Header: http.Header{"Authorization": {"Bearer " + key}}}, nil)
		server.Close()
		if err == nil || !strings.HasSuffix(err.Error(), before+"[removed]") {
			t.Errorf("error = %v", err)
		}
	}
}

func TestErrorsQuoteTheServer(t *testing.T) {
	t.Parallel()
	for body, want := range map[string]string{
		`{"message":"Bad credentials"}`: "Bad credentials", `{"error":{"message":"No such model"}}`: "No such model",
		`{"error":"overloaded"}`: "overloaded", `{"error":{"code":5}}`: "", `<html>`: "", `["x"]`: "",
		`{"message":"Validation Failed","errors":[{"code":"custom","field":"body","message":"body is too long"}]}`: "Validation Failed: body is too long",
		`{"message":"Validation Failed","errors":[{"code":"already_exists","field":"name"}]}`:                      "Validation Failed: name already_exists",
		`{"message":"Validation Failed","errors":["No commits between main and main"]}`:                            "Validation Failed: No commits between main and main",
		`{"message":"Invalid","errors":[]}`: "Invalid", `{"message":"Invalid","errors":[[7]]}`: "Invalid",
		`{"message":"Invalid","errors":{"name":["is missing"]}}`: "Invalid", `{"errors":["No such page"]}`: "No such page",
	} {
		if got := errorMessage([]byte(body), ""); got != want {
			t.Errorf("%s: %q, want %q", body, got, want)
		}
	}
	long := strings.Repeat("é", 400)
	for _, body := range []string{`{"error":"` + long + `"}`, `{"message":"Invalid","errors":["` + long + `"]}`} {
		if got := errorMessage([]byte(body), ""); len(got) > maxErrorMessage+3 || !strings.HasSuffix(got, "é…") {
			t.Errorf("a long message became %q", got)
		}
	}
}

func TestWithTimeoutChangesOnlyTheCopy(t *testing.T) {
	t.Parallel()
	client := newTestClient()
	if longer := client.WithTimeout(time.Hour); longer.http.Timeout != time.Hour || client.http.Timeout != defaultTimeout || longer.userAgent != client.userAgent {
		t.Errorf("%+v and %+v", longer, client)
	}
}

func TestContentIsSentAsItIs(t *testing.T) {
	t.Parallel()
	const secret = "a-key-without-a-known-form"
	var kind, got string
	var visits int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		visits++
		if r.URL.Path == "/moved" {
			http.Redirect(w, r, "/", http.StatusTemporaryRedirect)
			return
		}
		body, _ := io.ReadAll(r.Body)
		kind, got = r.Header.Get("Content-Type"), string(body)
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"error":"`+r.Header.Get("X-Api-Key")+` is wrong"}`)
	}))
	defer server.Close()
	request := Request{
		Method: http.MethodPost, URL: server.URL, Content: []byte("\x0a\x00{"), Secrets: []string{secret},
		Header: http.Header{"Content-Type": {"application/x-protobuf"}, "X-Api-Key": {secret}},
	}
	_, err := New("test").Bytes(t.Context(), request)
	if err == nil || strings.Contains(err.Error(), secret) || !strings.Contains(err.Error(), "[removed] is wrong") {
		t.Error(err)
	}
	if kind != "application/x-protobuf" || got != "\x0a\x00{" {
		t.Errorf("the server got %q as %s", got, kind)
	}
	// A shorter time keeps the choice.
	request.URL, visits = server.URL+"/moved", 0
	if _, err := New("test").WithoutRedirects().WithTimeout(time.Minute).Bytes(t.Context(), request); err == nil || visits != 1 {
		t.Errorf("%d visits, %v", visits, err)
	}
}
