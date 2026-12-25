package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
)

// client talks to a server as another program would.
type client struct {
	t     *testing.T
	in    *io.PipeWriter
	out   *bufio.Scanner
	ended chan error
}

type answer struct {
	JSONRPC string
	ID      any
	Result  map[string]any
	Error   *struct {
		Code    int
		Message string
		Data    map[string]any
	}
}

func start(t *testing.T, server *Server) *client {
	t.Helper()
	in, toServer := io.Pipe()
	fromServer, out := io.Pipe()
	talk := &client{t: t, in: toServer, out: bufio.NewScanner(fromServer), ended: make(chan error, 1)}
	talk.out.Buffer(nil, 1<<20)
	go func() {
		talk.ended <- server.Serve(t.Context(), in, out)
		_ = out.Close()
	}()
	t.Cleanup(func() { _ = toServer.Close(); _ = fromServer.Close() })
	return talk
}

func (c *client) send(line string) {
	c.t.Helper()
	if _, err := io.WriteString(c.in, line+"\n"); err != nil {
		c.t.Fatal(err)
	}
}

func (c *client) read() answer {
	c.t.Helper()
	if !c.out.Scan() {
		c.t.Fatalf("no answer: %v", c.out.Err())
	}
	var got answer
	if err := json.Unmarshal(c.out.Bytes(), &got); err != nil || got.JSONRPC != "2.0" {
		c.t.Fatalf("%s: %v", c.out.Text(), err)
	}
	return got
}

func (c *client) ask(line string) answer {
	c.t.Helper()
	c.send(line)
	return c.read()
}

// echo has one tool that repeats a text, and one that waits until it is told to
// stop.
func echo(stopped chan<- error) *Server {
	return &Server{Name: "test", Version: "1.0.0", Instructions: "Ask.", Tools: []Tool{
		{Name: "echo", Title: "Echo", Input: map[string]any{"type": "object"}, Call: func(_ context.Context, text json.RawMessage) (string, error) {
			arguments, err := Arguments[struct{ Text string }](text)
			if err == nil && arguments.Text == "" {
				err = errors.New("say something")
			}
			return arguments.Text, err
		}},
		{Name: "wait", Title: "Wait", Input: map[string]any{"type": "object"}, Call: func(ctx context.Context, _ json.RawMessage) (string, error) {
			<-ctx.Done()
			stopped <- ctx.Err()
			return "late", ctx.Err()
		}},
	}}
}

const (
	hello  = `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"x","version":"1"}}}`
	modern = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}`
)

func said(t *testing.T, got answer) (text string, failed bool) {
	t.Helper()
	content, _ := got.Result["content"].([]any)
	if len(content) != 1 {
		t.Fatalf("result = %v, error = %+v", got.Result, got.Error)
	}
	text, _ = content[0].(map[string]any)["text"].(string)
	failed, _ = got.Result["isError"].(bool)
	return text, failed
}

// Clients of the older versions say hello first.
func TestAClientOfAnOlderVersion(t *testing.T) {
	t.Parallel()
	for asked, want := range map[string]string{
		"2024-11-05": "2024-11-05", "2025-06-18": "2025-06-18", "2025-11-25": "2025-11-25",
		"2025-03-26": "2025-11-25", // it sends several messages in one
		"1900-01-01": "2025-11-25", "2026-07-28": "2025-11-25", "": "2025-11-25",
	} {
		talk := start(t, echo(nil))
		got := talk.ask(strings.Replace(hello, "2025-06-18", asked, 1))
		if got.Result["protocolVersion"] != want || got.Result["instructions"] != "Ask." || got.Result["resultType"] != nil {
			t.Errorf("%q: %v", asked, got.Result)
		}
	}

	talk := start(t, echo(nil))
	talk.ask(hello)
	talk.send(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	list := talk.ask(`{"jsonrpc":"2.0","id":"a","method":"tools/list"}`)
	tools, _ := list.Result["tools"].([]any)
	if len(tools) != 2 || list.ID != "a" {
		t.Fatalf("list = %+v", list)
	}
	hints, _ := tools[0].(map[string]any)["annotations"].(map[string]any)
	if hints["readOnlyHint"] != true || hints["destructiveHint"] != false {
		t.Errorf("hints = %v", hints)
	}
	if text, failed := said(t, talk.ask(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{"text":"a <b>"}}}`)); text != "a <b>" || failed {
		t.Errorf("echo = %q, %v", text, failed)
	}
}

// Since 2026-07-28, each request says which version it uses.
func TestAClientOfTheCurrentVersion(t *testing.T) {
	t.Parallel()
	talk := start(t, echo(nil))
	found := talk.ask(`{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{` + modern + `}}`)
	known, _ := found.Result["supportedVersions"].([]any)
	if !slices.Contains(known, any("2026-07-28")) || found.Result["resultType"] != "complete" || found.Result["instructions"] != "Ask." {
		t.Errorf("discover = %v", found.Result)
	}
	list := talk.ask(`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{` + modern + `}}`)
	if list.Result["resultType"] != "complete" || list.Result["_meta"] == nil {
		t.Errorf("list = %v", list.Result)
	}
	if text, failed := said(t, talk.ask(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{"text":"a"},`+modern+`}}`)); text != "a" || failed {
		t.Errorf("echo = %q, %v", text, failed)
	}
}

func TestWhatIsRefused(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		line string
		code int
	}{
		"no JSON":            {`{"jsonrpc":`, codeParse},
		"several in one":     {`[` + hello + `]`, codeParse},
		"no ID":              {`{"jsonrpc":"2.0","id":null,"method":"ping"}`, codeRequest},
		"half an ID":         {`{"jsonrpc":"2.0","id":1.5,"method":"ping"}`, codeRequest},
		"an object as ID":    {`{"jsonrpc":"2.0","id":{"a":1},"method":"ping"}`, codeRequest},
		"no JSON-RPC":        {`{"id":1,"method":"ping"}`, codeRequest},
		"no hello":           {`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, codeParams},
		"a list as params":   {`{"jsonrpc":"2.0","id":1,"method":"ping","params":[1]}`, codeParams},
		"no capabilities":    {`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`, codeParams},
		"an unknown version": {strings.Replace(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{`+modern+`}}`, "2026-07-28", "2099-01-01", 1), codeVersion},
		"an unknown method":  {`{"jsonrpc":"2.0","id":1,"method":"resources/list","params":{` + modern + `}}`, codeMethod},
		"an unknown tool":    {`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete",` + modern + `}}`, codeParams},
	} {
		talk := start(t, echo(nil))
		if got := talk.ask(tt.line); got.Error == nil || got.Error.Code != tt.code || got.Result != nil {
			t.Errorf("%s: %+v", name, got)
		}
		if got := talk.ask(`{"jsonrpc":"2.0","id":9,"method":"ping"}`); got.Error != nil || got.ID != 9.0 { // it goes on
			t.Errorf("%s: then ping = %+v", name, got)
		}
	}
}

// The other agent reads these, and can ask in a better way.
func TestMistakesOfTheOtherAgent(t *testing.T) {
	t.Parallel()
	talk := start(t, echo(nil))
	talk.ask(hello)
	for arguments, want := range map[string]string{
		`{}`:                        "say something",
		`null`:                      "say something",
		`{"text":1}`:                "do not fit",
		`{"text":"a","force":true}`: "force",
	} {
		text, failed := said(t, talk.ask(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":`+arguments+`}}`))
		if !failed || !strings.Contains(text, want) {
			t.Errorf("%s: %q, %v", arguments, text, failed)
		}
	}
}

func TestACallThatNobodyWantsAnyMore(t *testing.T) {
	t.Parallel()
	stopped := make(chan error, 1)
	talk := start(t, echo(stopped))
	talk.ask(hello)
	talk.send(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"wait"}}`)
	if got := talk.ask(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}}`); got.Error == nil || got.Error.Code != codeRequest {
		t.Errorf("a second call with the same ID: %+v", got)
	}
	talk.send(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}`)
	if err := <-stopped; !errors.Is(err, context.Canceled) {
		t.Errorf("the call ended with %v", err)
	}
	// Its answer would come before this one.
	if got := talk.ask(`{"jsonrpc":"2.0","id":2,"method":"ping"}`); got.ID != 2.0 {
		t.Errorf("a cancelled call has an answer: %+v", got)
	}
}

// The client closes its side when it ends. No call may go on after that.
func TestTheEnd(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		stopped := make(chan error, 2*maxOpen)
		talk := start(t, echo(stopped))
		talk.ask(hello)
		for id := range maxOpen {
			talk.send(`{"jsonrpc":"2.0","id":` + string(rune('1'+id%9)) + strings.Repeat("0", id/9) + `,"method":"tools/call","params":{"name":"wait"}}`)
		}
		if got := talk.ask(`{"jsonrpc":"2.0","id":"more","method":"tools/call","params":{"name":"wait"}}`); got.Error == nil || got.ID != "more" {
			t.Errorf("no limit: %+v", got)
		}
		synctest.Wait()
		_ = talk.in.Close()
		if err := <-talk.ended; err != nil {
			t.Error(err)
		}
		if len(stopped) != maxCalls { // the others never had their turn
			t.Errorf("%d calls ran at the same time, want %d", len(stopped), maxCalls)
		}
		if talk.out.Scan() {
			t.Errorf("an answer after the end: %s", talk.out.Text())
		}
	})
}

func TestAMessageWithoutEnd(t *testing.T) {
	t.Parallel()
	talk := start(t, echo(nil))
	go func() { _, _ = io.WriteString(talk.in, strings.Repeat("a", maxMessage+1)) }()
	if err := <-talk.ended; err == nil || !strings.Contains(err.Error(), "4 MB") {
		t.Errorf("Serve = %v", err)
	}
}

// brokenPipe is the output of a server whose client is gone.
type brokenPipe struct{}

func (brokenPipe) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestNobodyListens(t *testing.T) {
	t.Parallel()
	in, client := io.Pipe()
	go func() { _, _ = io.WriteString(client, hello+"\n") }()
	if err := echo(nil).Serve(t.Context(), in, brokenPipe{}); !errors.Is(err, io.ErrClosedPipe) {
		t.Errorf("Serve = %v", err)
	}
}
