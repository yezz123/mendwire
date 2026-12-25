package traces

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/httpx"
	"github.com/yezz123/mendwire/internal/traces/tracestest"
)

const key = "lsv2_tr_" + "0123456789abcdef0123456789abcdef"

func open(t *testing.T, getenv func(string) string) *Sender {
	t.Helper()
	sender, err := Open(getenv, httpx.New("test"), "1.2.3")
	if err != nil || sender == nil {
		t.Fatal(sender, err)
	}
	return sender
}

// begin starts the first step about a repository that may be sent.
func begin(t *testing.T) (*tracestest.Service, *Sender, *Span) {
	t.Helper()
	service := tracestest.Start(t)
	sender := open(t, service.Getenv("acme/web, acme/api"))
	_, span := Begin(With(t.Context(), sender), "acme/web", "question")
	return service, sender, span
}

func closed(t *testing.T, sender *Sender) {
	t.Helper()
	if said, err := sender.Close(); err != nil {
		t.Fatalf("%q, %v", said, err)
	}
}

func TestOnlyAPersonTurnsItOn(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct{ repositories, address, headers, want string }{
		"nothing":            {want: "off"},
		"for other programs": {address: "https://north.example/otel", headers: "x-api-key=" + key, want: "off"},
		"no address":         {repositories: "acme/web", headers: "x-api-key=" + key, want: "has to be the address"},
		"not encrypted":      {repositories: "acme/web", address: "http://north.example", want: "https://"},
		"a password":         {repositories: "acme/web", address: "https://sam:" + key + "@north.example", want: "without a password"},
		"no name":            {repositories: "acme/web", address: "https://north.example", headers: key, want: "name=value"},
		"a broken sign":      {repositories: "acme/web", address: "https://north.example", headers: "x-api-key=%zz" + key, want: "name=value"},
		"all repositories":   {repositories: "acme/*", address: "https://north.example", want: "has to list repositories"},
		"no owner":           {repositories: "web", address: "https://north.example", want: "has to list repositories"},
		"complete":           {repositories: " acme/web ,", address: " https://north.example/otel/ ", headers: "x-api-key=" + key, want: "on"},
		"this computer":      {repositories: "acme/web", address: "http://localhost:6006", want: "on"},
	} {
		sender, err := Open(func(name string) string {
			return map[string]string{Repositories: tt.repositories, address: tt.address, headers: tt.headers}[name]
		}, httpx.New("test"), "")
		switch {
		case tt.want == "off" && (sender != nil || err != nil), tt.want == "on" && (sender == nil || err != nil):
			t.Errorf("%s: %v, %v", name, sender, err)
		case tt.want != "off" && tt.want != "on" && (err == nil || !strings.Contains(err.Error(), tt.want) || strings.Contains(err.Error(), key)):
			t.Errorf("%s: %v", name, err)
		case name == "complete" && sender.url != "https://north.example/otel/v1/traces":
			t.Errorf("%s: %s", name, sender.url)
		}
	}
}

func TestOnlyNamedRepositoriesAreSent(t *testing.T) {
	t.Parallel()
	service := tracestest.Start(t)
	sender := open(t, service.Getenv("acme/web"))
	ctx := With(t.Context(), sender)
	for _, name := range []string{"", "acme/api", "acme/web2", "web"} {
		if _, span := Begin(ctx, name, "question"); span != nil {
			t.Errorf("the work on %q is sent", name)
		}
	}
	if _, span := Begin(t.Context(), "acme/web", "question"); span != nil {
		t.Error("work is sent although nobody wants it")
	}
	if said, err := sender.Close(); err != nil || !strings.Contains(said, "no agent worked on a repository in MENDWIRE_TRACES") {
		t.Errorf("%q, %v", said, err)
	}
	if _, span := Begin(ctx, "Acme/Web", "question"); span == nil { // GitHub does not tell them apart
		t.Error("the work on Acme/Web is not sent")
	}
}

func TestAPersonSeesTheTree(t *testing.T) {
	t.Parallel()
	service, sender, first := begin(t)
	first.Set(Given, map[string]any{"b": 1, "a": "<tag> & é"})
	turn := first.Child(Model, "turn")
	turn.Set(TokensIn, 12)
	turn.Note("cost_usd", 0.25)
	turn.Note("known", true)
	turn.End(nil)
	use := first.Child(Tool, "read_file")
	use.End(errors.New("there is no such file"))
	use.End(nil) // only the first end counts
	left := first.Child(Work, "slow")
	if len(service.Spans()) > 0 {
		t.Error("something was sent before the end")
	}
	first.End(nil)
	first.End(errors.New("late"))
	left.Set(CameOut, "late")
	left.End(nil)
	if first.Child(Work, "late") != nil {
		t.Error("a step began after the end")
	}
	said, err := sender.Close()
	if err != nil || !strings.Contains(said, "were sent to 127.0.0.1") || !strings.Contains(said, "for 1 questions") {
		t.Errorf("%q, %v", said, err)
	}
	if want := "question\n  turn\n  read_file ! there is no such file\n  slow ! " + stillOn + "\n"; service.Tree() != want {
		t.Errorf("the service shows\n%s", service.Tree())
	}
	spans := service.Spans()
	if got := spans[0].Values; got[Given] != `{"a":"<tag> & é","b":1}` || got["langsmith.metadata.repository"] != "acme/web" || got["langsmith.span.kind"] != "chain" {
		t.Errorf("%v", got)
	}
	if got := spans[1].Values; got[TokensIn] != 12 || got["langsmith.metadata.cost_usd"] != 0.25 || got["langsmith.metadata.known"] != true || got["langsmith.span.kind"] != "llm" {
		t.Errorf("%v", got)
	}
	if spans[0].Start == 0 || spans[1].End < spans[1].Start || spans[1].Trace != spans[0].Trace || len(spans[0].Trace) != 32 || len(spans[0].ID) != 16 {
		t.Errorf("%+v", spans)
	}
	if _, has := spans[3].Values[CameOut]; has {
		t.Error("something was added after the end")
	}
}

// Everything goes to somebody else's computer, so no key may be in any part of it.
func TestNoKeyLeaves(t *testing.T) {
	t.Parallel()
	service, sender, first := begin(t)
	token := "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789"
	for _, secret := range []string{token, key, tracestest.Key} {
		step := first.Child(Tool, "use "+secret)
		step.Set(Given, "line\n"+secret)
		step.Set(CameOut, map[string]any{secret: []any{"line\n" + secret, "\t" + secret, "\x01" + secret, `{"code":"line\n` + secret + `"}`}})
		step.Note("cut", strings.Repeat("x", maxText-10)+" "+secret)
		step.End(errors.New("refused: " + secret))
	}
	first.End(nil)
	closed(t, sender)
	all := fmt.Sprintf("%+v", service.Spans())
	for _, secret := range []string{token, key, tracestest.Key} {
		if strings.Contains(all, secret) || strings.Contains(all, secret[:9]) {
			t.Errorf("%s… was sent", secret[:9])
		}
	}
	if got := strings.Count(all, "[removed]"); got < 24 {
		t.Errorf("only %d keys were removed", got)
	}
}

func TestTooMuchIsLeftOut(t *testing.T) {
	t.Parallel()
	service, sender, first := begin(t)
	first.Set(Given, strings.Repeat("é", maxText))
	first.tree.size = maxTree - 1
	for range 2 {
		first.Child(Tool, "read_file").Set(CameOut, "code")
	}
	for range maxSpans {
		first.Child(Tool, "more")
	}
	first.End(nil)
	closed(t, sender)
	spans := service.Spans()
	if text, _ := spans[0].Values[Given].(string); !strings.HasSuffix(text, fmt.Sprintf("é\n[%d more bytes were left out]", maxText)) {
		t.Errorf("the text ends with %q", text[len(text)-60:])
	}
	if spans[1].Values[CameOut] != "code" || spans[2].Values[CameOut] != noRoom {
		t.Errorf("the last texts are %v and %v", spans[1].Values[CameOut], spans[2].Values[CameOut])
	}
	if len(spans) != maxSpans || spans[0].Values["langsmith.metadata.steps_left_out"] != 3 {
		t.Errorf("%d steps, and %v left out", len(spans), spans[0].Values["langsmith.metadata.steps_left_out"])
	}
}

// A service refuses a request that is too large, and can forget a step whose parent
// comes late.
func TestMuchComesInParts(t *testing.T) {
	t.Parallel()
	service, sender, first := begin(t)
	for i := range 5 {
		step := first.Child(Work, "agent")
		step.Child(Tool, "read_file")
		step.attributes = append(step.attributes, attribute{CameOut, strings.Repeat("y", maxBody/2-i)})
	}
	first.End(nil)
	closed(t, sender)
	if service.Requests() < 3 || len(service.Spans()) != 11 {
		t.Errorf("%d steps in %d requests", len(service.Spans()), service.Requests())
	}
	known := map[string]bool{"": true}
	for _, span := range service.Spans() {
		if !known[span.Parent] {
			t.Errorf("%s came before its parent", span.Name)
		}
		known[span.ID] = true
	}
}

func TestAServiceThatFails(t *testing.T) {
	t.Parallel()
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("the key went to another address") }))
	defer other.Close()
	for name, tt := range map[string]struct {
		answer http.HandlerFunc
		want   string
	}{
		"a wrong key": {func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprintf(w, `{"error":"the key %s is wrong"}`, r.Header.Get("X-Api-Key"))
		}, "403 Forbidden: the key [removed] is wrong"},
		"a redirect": {func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
		}, "307"},
	} {
		server := httptest.NewServer(tt.answer)
		sender := open(t, func(name string) string {
			return map[string]string{Repositories: "acme/web", address: server.URL, headers: "x-api-key=" + key}[name]
		})
		_, span := Begin(With(t.Context(), sender), "acme/web", "question")
		span.End(nil)
		said, err := sender.Close()
		if said != "" || err == nil || !strings.Contains(err.Error(), tt.want) || strings.Contains(err.Error(), key) || !strings.Contains(err.Error(), "1 of 1 questions") {
			t.Errorf("%s: %q, %v", name, said, err)
		}
		server.Close()
	}
}

// The steps are sent in the background, where a crash would end the whole program.
func TestACrashWhileSendingIsOnlyAProblem(t *testing.T) {
	t.Parallel()
	service := tracestest.Start(t)
	sender := open(t, service.Getenv("acme/web"))
	sender.send([]*Span{nil})
	if said, err := sender.Close(); said != "" || err == nil || !strings.Contains(err.Error(), "1 of 1 questions and changes could not be sent: a crash of Mendwire, so please report this: ") {
		t.Errorf("%q, %v", said, err)
	}
}

// A command that was stopped still sends what it has, but nobody waits for ever.
func TestTheEndComesSoon(t *testing.T) {
	t.Parallel()
	free := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-free }))
	defer server.Close()
	defer close(free)
	sender := open(t, func(name string) string {
		return map[string]string{Repositories: "acme/web", address: server.URL}[name]
	})
	sender.patience = 50 * time.Millisecond
	ctx, stop := context.WithCancel(With(t.Context(), sender))
	_, span := Begin(ctx, "acme/web", "question")
	stop()
	span.End(ctx.Err())
	started := time.Now()
	if _, err := sender.Close(); err == nil || time.Since(started) > 5*time.Second {
		t.Errorf("%v after %s", err, time.Since(started))
	}
}

func TestNilIsOff(t *testing.T) {
	t.Parallel()
	var span *Span
	span.Set(Given, "x")
	span.Note("a", 1)
	span.Child(Tool, "x").End(nil)
	span.End(nil)
	var sender *Sender
	if said, err := sender.Close(); said != "" || err != nil {
		t.Error(said, err)
	}
	if ctx := With(t.Context(), nil); ctx != t.Context() {
		t.Error("the context changed")
	}
}
