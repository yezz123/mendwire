package httpx

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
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

func TestErrorsQuoteTheServer(t *testing.T) {
	t.Parallel()
	for body, want := range map[string]string{
		`{"message":"Bad credentials"}`: "Bad credentials", `{"error":{"message":"No such model"}}`: "No such model",
		`{"error":"overloaded"}`: "overloaded", `{"error":{"code":5}}`: "", `<html>`: "", `["x"]`: "",
	} {
		if got := errorMessage([]byte(body)); got != want {
			t.Errorf("%s: %q, want %q", body, got, want)
		}
	}
	if got := errorMessage([]byte(`{"error":"` + strings.Repeat("é", 400) + `"}`)); len(got) > maxErrorMessage+3 || !strings.HasSuffix(got, "é…") {
		t.Errorf("a long message became %q", got)
	}
}

func TestWithTimeoutChangesOnlyTheCopy(t *testing.T) {
	t.Parallel()
	client := newTestClient()
	if longer := client.WithTimeout(time.Hour); longer.http.Timeout != time.Hour || client.http.Timeout != defaultTimeout || longer.userAgent != client.userAgent {
		t.Errorf("%+v and %+v", longer, client)
	}
}
