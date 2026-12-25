// Package mcp lets another program on this computer, such as a coding agent, use
// tools through the Model Context Protocol. The other program starts Mendwire,
// and both talk over the standard streams, one JSON message on each line.
//
// It has the part of the protocol that tools need, and nothing else.
package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
)

const (
	// current is the version of the protocol in which each request names its
	// version, and nothing comes before the first question.
	current = "2026-07-28"

	maxMessage = 4 << 20 // bytes; a question is far smaller
	maxCalls   = 4       // that work at the same time
	maxOpen    = 64      // calls without an answer
)

// older are the versions in which a client says hello first, the newest one at
// the start. The one of 2025-03-26 is missing: it wants several messages in one.
var older = []string{"2025-11-25", "2025-06-18", "2024-11-05"}

func versions() []string { return append([]string{current}, older...) }

// The codes of errors, from JSON-RPC and from the protocol.
const (
	codeParse   = -32700
	codeRequest = -32600
	codeMethod  = -32601
	codeParams  = -32602
	codeVersion = -32022
)

// Tool is something that the other program can ask for.
type Tool struct {
	Name, Title string
	// Description tells the other agent when to use the tool, and how.
	Description string
	// Input is the JSON Schema of the arguments.
	Input map[string]any
	// Call answers with a text. The other agent reads an error as well, so that it
	// can ask in a better way.
	Call func(ctx context.Context, arguments json.RawMessage) (string, error)
}

// Server offers tools that only read.
type Server struct {
	Name, Version string
	// Instructions tell the other agent what the server is for.
	Instructions string
	Tools        []Tool
}

// Arguments reads the arguments of a call. A name that the tool does not know is
// an error, because the other agent would think that it had an effect.
func Arguments[T any](text json.RawMessage) (T, error) {
	var arguments T
	if len(text) == 0 || string(text) == "null" {
		return arguments, nil
	}
	decoder := json.NewDecoder(bytes.NewReader(text))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&arguments); err != nil {
		return arguments, fmt.Errorf("these arguments do not fit: %w", err)
	}
	return arguments, nil
}

// message is what a client sends. Without an ID, it wants no answer.
type message struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

// params has what the methods need, each its own part.
type params struct {
	Meta struct {
		Version      *string         `json:"io.modelcontextprotocol/protocolVersion"`
		Capabilities json.RawMessage `json:"io.modelcontextprotocol/clientCapabilities"`
	} `json:"_meta"`
	ProtocolVersion string          `json:"protocolVersion"` // of initialize
	Name            string          `json:"name"`            // of tools/call
	Arguments       json.RawMessage `json:"arguments"`       // the same
	RequestID       json.RawMessage `json:"requestId"`       // of notifications/cancelled
}

type response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *failure        `json:"error,omitempty"`
}

type failure struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

// session is the talk with one client.
type session struct {
	*Server
	greeted bool // the client said hello, as the older versions want it
	turns   chan struct{}
	working sync.WaitGroup
	broken  context.CancelCauseFunc

	mu   sync.Mutex // for what is below
	out  io.Writer
	open map[string]context.CancelFunc // the calls without an answer, by their ID
}

// Serve answers until the client closes its side. It waits for calls that still
// work, after it told them to stop.
func (s *Server) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	ctx, broken := context.WithCancelCause(ctx)
	talk := &session{Server: s, turns: make(chan struct{}, maxCalls), broken: broken, out: out, open: map[string]context.CancelFunc{}}
	defer talk.working.Wait()
	defer broken(nil)

	lines, ended := make(chan []byte), make(chan error, 1)
	go func() { // reading cannot be stopped, so it must not hold up the end
		scanner := bufio.NewScanner(in)
		scanner.Buffer(nil, maxMessage)
		for scanner.Scan() {
			select {
			case lines <- bytes.Clone(scanner.Bytes()):
			case <-ctx.Done():
				return
			}
		}
		ended <- scanner.Err()
	}()
	for {
		select {
		case line := <-lines:
			talk.take(ctx, line)
		case err := <-ended:
			if errors.Is(err, bufio.ErrTooLong) {
				err = fmt.Errorf("a message is longer than %d MB", maxMessage>>20)
			}
			return err
		case <-ctx.Done():
			return context.Cause(ctx)
		}
	}
}

// take handles one message.
func (s *session) take(ctx context.Context, line []byte) {
	if len(bytes.TrimSpace(line)) == 0 {
		return
	}
	var request message
	if err := json.Unmarshal(line, &request); err != nil {
		s.fail(nil, codeParse, "this is not a JSON-RPC message")
		return
	}
	var given params
	badParams := len(request.Params) > 0 && json.Unmarshal(request.Params, &given) != nil
	switch {
	case len(request.ID) == 0:
		if request.Method == "notifications/cancelled" && !badParams {
			s.cancel(given.RequestID)
		}
		return
	case request.Method == "": // an answer, and this server asks nothing
		return
	case request.JSONRPC != "2.0" || !validID(request.ID):
		s.fail(nil, codeRequest, "this is not a JSON-RPC request")
		return
	case badParams:
		s.fail(request.ID, codeParams, "the parameters do not fit")
		return
	}
	s.answer(ctx, request, given)
}

// validID reports whether an ID is a text or a whole number.
func validID(id json.RawMessage) bool {
	return id[0] == '"' || !strings.ContainsAny(string(id), "ntf[{.eE") // null, true, false, and numbers that are not whole
}

// answer handles a request.
func (s *session) answer(ctx context.Context, request message, given params) {
	modern := given.Meta.Version != nil
	switch {
	case modern && *given.Meta.Version != current:
		s.send(response{ID: request.ID, Error: &failure{
			Code: codeVersion, Message: "Unsupported protocol version",
			Data: map[string]any{"supported": versions(), "requested": *given.Meta.Version},
		}})
		return
	case modern && len(given.Meta.Capabilities) == 0:
		s.fail(request.ID, codeParams, "_meta has no io.modelcontextprotocol/clientCapabilities")
		return
	case !modern && !s.greeted && request.Method != "initialize" && request.Method != "ping":
		s.fail(request.ID, codeParams, "_meta has no io.modelcontextprotocol/protocolVersion. This server knows the versions "+strings.Join(versions(), ", "))
		return
	}
	switch request.Method {
	case "initialize":
		s.greeted = true
		version := given.ProtocolVersion
		if !slices.Contains(older, version) {
			version = older[0]
		}
		s.succeed(request.ID, false, map[string]any{
			"protocolVersion": version, "capabilities": capabilities(), "serverInfo": s.info(), "instructions": s.Instructions,
		})
	case "server/discover":
		s.succeed(request.ID, modern, map[string]any{
			"supportedVersions": versions(), "capabilities": capabilities(), "instructions": s.Instructions,
			"ttlMs": 0, "cacheScope": "private",
		})
	case "ping":
		s.succeed(request.ID, modern, map[string]any{})
	case "tools/list":
		s.succeed(request.ID, modern, map[string]any{"tools": s.list(), "ttlMs": 0, "cacheScope": "private"})
	case "tools/call":
		s.call(ctx, request.ID, modern, given)
	default:
		s.fail(request.ID, codeMethod, "this server has no such method")
	}
}

func capabilities() map[string]any { return map[string]any{"tools": map[string]any{}} }

func (s *session) info() map[string]any {
	return map[string]any{"name": s.Name, "version": s.Version}
}

func (s *session) list() []map[string]any {
	list := make([]map[string]any, 0, len(s.Tools))
	for _, tool := range s.Tools {
		list = append(list, map[string]any{
			"name": tool.Name, "title": tool.Title, "description": tool.Description, "inputSchema": tool.Input,
			"annotations": map[string]any{"title": tool.Title, "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": true},
		})
	}
	return list
}

// call starts a tool. Other messages are handled while it works.
func (s *session) call(ctx context.Context, id json.RawMessage, modern bool, given params) {
	index := slices.IndexFunc(s.Tools, func(tool Tool) bool { return tool.Name == given.Name })
	if index < 0 {
		s.fail(id, codeParams, "this server has no such tool")
		return
	}
	wanted, stop := context.WithCancel(ctx)
	if problem := s.begin(id, stop); problem != "" {
		stop()
		s.fail(id, codeRequest, problem)
		return
	}
	// At the end, the first calls that stop make room for others, which hear about it
	// a moment later. So this looks at both.
	over := func() bool { return ctx.Err() != nil || wanted.Err() != nil }
	s.working.Go(func() {
		defer stop()
		text, err := "", error(nil)
		select {
		case s.turns <- struct{}{}:
			if !over() {
				text, err = s.Tools[index].Call(wanted, given.Arguments)
			}
			<-s.turns
		case <-wanted.Done():
		}
		if waits := s.finish(id); !waits || over() { // the client cancelled the call, or is gone
			return
		}
		if err != nil {
			text = err.Error()
		}
		s.succeed(id, modern, map[string]any{"content": []map[string]any{{"type": "text", "text": text}}, "isError": err != nil})
	})
}

// begin remembers a call. It returns why the call cannot start, or "".
func (s *session) begin(id json.RawMessage, stop context.CancelFunc) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch _, taken := s.open[string(id)]; {
	case taken:
		return "another call has the same ID"
	case len(s.open) >= maxOpen:
		return "too many calls wait for an answer"
	}
	s.open[string(id)] = stop
	return ""
}

// finish forgets a call, and reports whether the client still waits for it.
func (s *session) finish(id json.RawMessage) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, waits := s.open[string(id)]
	delete(s.open, string(id))
	return waits
}

func (s *session) cancel(id json.RawMessage) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if stop, found := s.open[string(id)]; found {
		stop()
		delete(s.open, string(id))
	}
}

func (s *session) succeed(id json.RawMessage, modern bool, result map[string]any) {
	if modern {
		result["resultType"] = "complete"
		result["_meta"] = map[string]any{"io.modelcontextprotocol/serverInfo": s.info()}
	}
	s.send(response{ID: id, Result: result})
}

// fail answers with an error. Without an ID, nobody can tell to what.
func (s *session) fail(id json.RawMessage, code int, text string) {
	if id == nil {
		id = json.RawMessage("null")
	}
	s.send(response{ID: id, Error: &failure{Code: code, Message: text}})
}

func (s *session) send(answer response) {
	answer.JSONRPC = "2.0"
	line, err := json.Marshal(answer)
	if err != nil {
		s.broken(err)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.out.Write(append(line, '\n')); err != nil {
		s.broken(fmt.Errorf("the other program does not listen any more: %w", err))
	}
}
