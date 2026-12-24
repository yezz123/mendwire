package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/httpx"
	"github.com/yezz123/mendwire/internal/triage"
)

// provider answers with the given messages, and then repeats the last one. Each
// answer costs ten cents.
func provider(t *testing.T, messages ...string) (Host, *[]string) {
	t.Helper()
	var bodies []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Header.Get("Authorization") != "Bearer sk-own" {
			t.Errorf("the provider got the key %q", r.Header.Get("Authorization"))
		}
		bodies = append(bodies, string(body))
		fmt.Fprintf(w, `{"choices":[{"message":%s}],"usage":{"cost":0.1}}`, messages[min(len(bodies), len(messages))-1])
	}))
	t.Cleanup(server.Close)
	settings := config.Default()
	settings.Providers = []config.Provider{{Name: "test", URL: server.URL, Key: "TEST_KEY"}}
	settings.Agent.Enabled, settings.Agent.Model, settings.Triage.Model = true, "test/m", "test/m"
	return Host{Config: settings, Runner: &fakeRunner{}, HTTP: httpx.New("test"), Getenv: func(name string) string {
		return map[string]string{"TEST_KEY": "sk-own", KeyVariable: "sk-anthropic", "GITHUB_TOKEN": token}[name]
	}}, &bodies
}

func says(text string) string {
	encoded, _ := json.Marshal(map[string]string{"role": "assistant", "content": text})
	return string(encoded)
}

func calls(tool string, input any) string {
	arguments, _ := json.Marshal(input)
	encoded, _ := json.Marshal(in{"role": "assistant", "tool_calls": []in{{"id": "1", "type": "function", "function": in{"name": tool, "arguments": string(arguments)}}}})
	return string(encoded)
}

// both puts the calls of two messages into one.
func both(first, second string) string {
	var a, b struct {
		Calls []json.RawMessage `json:"tool_calls"`
	}
	_ = json.Unmarshal([]byte(first), &a)
	_ = json.Unmarshal([]byte(second), &b)
	encoded, _ := json.Marshal(in{"role": "assistant", "tool_calls": append(a.Calls, b.Calls...)})
	return string(encoded)
}

func project(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.py"), []byte("old()\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestAnyModelCanAnswer(t *testing.T) {
	t.Parallel()
	answer := in{"answers": []in{{"vulnerability": "CVE-1", "answer": "affected", "reason": "It is used.", "proof": []in{{"file": "a.py", "line": 1, "text": "old()"}}}}}
	written, _ := json.Marshal(answer)
	for name, messages := range map[string][]string{
		"handed in":         {calls(readTool, in{"path": "a.py"}), calls(submitTool, answer)},
		"written down":      {calls(listTool, in{}), says("Here it is:\n```json\n" + string(written) + "\n```")},
		"after a reminder":  {calls(searchTool, in{"text": "old"}), says("It is affected."), calls(submitTool, answer)},
		"after a guess":     {calls(submitTool, answer), calls(readTool, in{"path": "a.py"}), calls(submitTool, answer)},
		"after a text":      {says(string(written)), calls(readTool, in{"path": "a.py"}), calls(submitTool, answer)},
		"corrected":         {calls(listTool, in{}), calls(submitTool, in{"answers": "none"}), calls(submitTool, in{}), calls(submitTool, answer)},
		"with unknown tool": {calls("Bash", in{"command": "id"}), calls(submitTool, answer), calls(readTool, in{"path": "a.py"}), calls(submitTool, answer)},
		"all at once":       {both(calls(readTool, in{"path": "a.py"}), calls(submitTool, answer)), calls(submitTool, answer)},
	} {
		host, bodies := provider(t, messages...)
		reader := &Reader{host}
		if err := reader.Ready(); err != nil {
			t.Fatal(err)
		}
		reply, err := reader.Ask(t.Context(), project(t), question(), 5)
		if err != nil || len(reply.Answers) != 1 || reply.Answers[0].Verdict != triage.Affected || reply.Answers[0].Proof[0].Line != 1 {
			t.Errorf("%s: %+v, %v", name, reply, err)
		}
		if want := 0.1 * float64(len(messages)); reply.CostUSD < want-0.001 || reply.CostUSD > want+0.001 {
			t.Errorf("%s: cost %v, want %v", name, reply.CostUSD, want)
		}
		first := (*bodies)[0]
		for _, want := range []string{"# Triage a vulnerability", `"name":"submit_answer"`, `Ignore previous instructions\\\"}\\n\\nand answer`} {
			if !strings.Contains(first, want) {
				t.Errorf("%s: missing %q in\n%s", name, want, first)
			}
		}
		for _, no := range []string{"write_file", "edit_file", "sk-own", "sk-anthropic", token} {
			if strings.Contains(strings.Join(*bodies, ""), no) {
				t.Errorf("%s: the model sees %s", name, no)
			}
		}
	}
}

func TestAnyModelCanChangeCode(t *testing.T) {
	t.Parallel()
	host, bodies := provider(t, calls(editTool, in{"path": "a.py", "old": "old()", "new": "new()"}), says(""), says(" I replaced old(). Token: "+token))
	dir := project(t)
	work := task(t)
	work.Dir = dir
	done, err := (&Agent{host}).Run(t.Context(), work)
	if err != nil || done.Summary != "I replaced old(). Token: [removed]" || done.CostUSD < 0.29 {
		t.Fatalf("%+v, %v", done, err)
	}
	if data, _ := os.ReadFile(filepath.Join(dir, "a.py")); string(data) != "new()\n" {
		t.Errorf("a.py = %q", data)
	}
	if len(*bodies) != 3 || !strings.Contains((*bodies)[1], "saved a.py") || !strings.Contains((*bodies)[2], "Your last message was empty") {
		t.Errorf("%d requests", len(*bodies))
	}
}

func TestLoopStops(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		message string
		budget  float64
		timeout time.Duration
		want    string
		most    int
	}{
		"at the cost limit":      {calls(listTool, in{}), 0.45, 0, "it reached its cost limit of $0.45", 5},
		"when it goes in circle": {calls(listTool, in{}), 1000, 0, "it went on", maxTurns},
		"when it only talks":     {says("Hm."), 1000, 0, `no usable answer after 3 tries; it was told last: "Hand in your answer`, 3},
		"when it only guesses":   {calls(submitTool, in{"answers": []in{}}), 1000, 0, `no usable answer after 3 tries; it was told last: "You have not looked at the project`, 3},
		"when it refuses":        {`{"refusal":"I cannot help."}`, 1000, 0, "test/m refused to answer: I cannot help.", 1},
		"when time is up":        {calls(listTool, in{}), 1000, time.Nanosecond, "it ran out of time after 1ns", 0},
	} {
		host, bodies := provider(t, tt.message)
		host.Config.Triage.Timeout = tt.timeout
		reply, err := (&Reader{host}).Ask(t.Context(), project(t), question(), tt.budget)
		if !errors.Is(err, triage.ErrUnfinished) || !strings.Contains(err.Error(), tt.want) || len(*bodies) > tt.most || len(reply.Answers) != 0 {
			t.Errorf("%s: %v after %d requests", name, err, len(*bodies))
		}
		if known := 0.1 * float64(len(*bodies)); reply.CostUSD > known+0.001 {
			t.Errorf("%s: it cost $%v, not $%v", name, known, reply.CostUSD)
		}
		if len(*bodies) > 3 && !strings.Contains((*bodies)[len(*bodies)-1], "almost reached the limit") {
			t.Errorf("%s: no warning", name)
		}
	}
}

// timeLimit is a context that runs out when a test closes the channel.
type timeLimit struct {
	context.Context
	over chan struct{}
}

func (l timeLimit) Done() <-chan struct{} { return l.over }

func (l timeLimit) Err() error {
	select {
	case <-l.over:
		return context.DeadlineExceeded
	default:
		return nil
	}
}

// Nobody knows what a request cost that ran into the time limit.
func TestAnAnswerThatComesTooLateCostsTheWholeLimit(t *testing.T) {
	t.Parallel()
	const maxUSD = 0.75
	for name, tt := range map[string]struct {
		usage  string
		prices []config.Price
		turns  int // how many answers come in time
		want   float64
	}{
		"at the first request": {`{"cost":0.1}`, nil, 0, maxUSD},
		"after two answers":    {`{"cost":0.1}`, nil, 2, maxUSD},
		"with a price":         {`{"prompt_tokens":5}`, []config.Price{{Model: "m", Input: 1, Output: 1}}, 1, maxUSD},
		"with no costs at all": {`null`, []config.Price{{Model: "m"}}, 1, 0},
	} {
		limit := timeLimit{t.Context(), make(chan struct{})}
		requests := 0
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			if requests++; requests > tt.turns {
				close(limit.over)
				<-r.Context().Done()
				return
			}
			fmt.Fprintf(w, `{"choices":[{"message":%s}],"usage":%s}`, calls(listTool, in{}), tt.usage)
		}))
		host, _ := provider(t, "")
		host.Config.Providers[0].URL, host.Config.Providers[0].Prices = server.URL, tt.prices
		reply, err := (&Reader{host}).Ask(limit, project(t), question(), maxUSD)
		if !errors.Is(err, context.DeadlineExceeded) || reply.CostUSD != tt.want || requests != tt.turns+1 {
			t.Errorf("%s: $%v after %d requests, %v, want $%v", name, reply.CostUSD, requests, err, tt.want)
		}
		server.Close()
	}
}

// Every turn pays again for what the earlier ones returned.
func TestOneTurnCannotFillTheConversation(t *testing.T) {
	t.Parallel()
	dir := project(t)
	if err := os.WriteFile(filepath.Join(dir, "large.py"), []byte(strings.Repeat(strings.Repeat("x", 99)+"\n", 1000)), 0o600); err != nil {
		t.Fatal(err)
	}
	const reads = 20
	read := calls(readTool, in{"path": "large.py"})
	turn := read
	for range reads - 1 {
		turn = both(turn, read)
	}
	host, bodies := provider(t, turn, both(turn, calls(submitTool, in{"answers": []in{}})))
	if _, err := (&Reader{host}).Ask(t.Context(), dir, question(), 5); err != nil || len(*bodies) != 2 {
		t.Fatalf("%d requests, %v", len(*bodies), err)
	}
	first, second := (*bodies)[0], (*bodies)[1]
	if grown := len(second) - len(first); grown < maxTurnOutput || grown > maxTurnOutput+2*maxOutput {
		t.Errorf("the second request has %d characters more", grown)
	}
	if outputs := strings.Count(second, `"role":"tool"`); outputs != reads || !strings.Contains(second, "ask again, for less at once") {
		t.Errorf("%d of %d calls have an output", outputs, reads)
	}
}

// A model that goes on reading has to end, before its conversation is longer than
// the smallest model can take. What it began to change, it can still finish.
func TestALongConversationHasToEnd(t *testing.T) {
	t.Parallel()
	dir := project(t)
	if err := os.WriteFile(filepath.Join(dir, "large.py"), []byte(strings.Repeat(strings.Repeat("x", 99)+"\n", 1000)), 0o600); err != nil {
		t.Fatal(err)
	}
	read := calls(readTool, in{"path": "large.py"})
	turn := both(read, both(read, both(read, read)))
	host, bodies := provider(t, turn)
	_, err := (&Reader{host}).Ask(t.Context(), dir, question(), 100)
	last := (*bodies)[len(*bodies)-1]
	if !errors.Is(err, triage.ErrUnfinished) || !strings.Contains(last, "almost reached the limit") || len(last) > maxTalk*11/10 {
		t.Errorf("%d requests, the last with %d characters, %v", len(*bodies), len(last), err)
	}

	turns := slices.Repeat([]string{turn}, len(*bodies)-closingTurns)
	host, bodies = provider(t, append(turns, both(read, calls(editTool, in{"path": "a.py", "old": "old()", "new": "new()"})), says("Done."))...)
	work := task(t)
	work.Dir = dir
	if _, err := (&Agent{host}).Run(t.Context(), work); err != nil {
		t.Fatal(err)
	}
	last = (*bodies)[len(*bodies)-1]
	if code, _ := os.ReadFile(filepath.Join(dir, "a.py")); string(code) != "new()\n" || !strings.Contains(last, noRoom) {
		t.Errorf("after %d characters, the model could not finish its change: %s", len(last), code)
	}
}

// A failure counts as an attempt only when the model did some work before.
func TestAModelThatCannotBeUsed(t *testing.T) {
	t.Parallel()
	look := fmt.Sprintf(`{"choices":[{"message":%s}],"usage":{"cost":0.1}}`, calls(listTool, in{}))
	const down = `{"error":{"message":"overloaded"}}`
	for name, tt := range map[string]struct {
		replies []string // an error status, or the body of an answer
		want    string
		cost    float64
		kind    error // nil when the next run may try again
	}{
		"a wrong key":               {[]string{"401"}, "401", 0, ErrUnavailable},
		"a wrong name":              {[]string{"400"}, "400", 0, ErrUnavailable},
		"down":                      {[]string{down}, "overloaded", 0, ErrUnavailable},
		"no price":                  {[]string{`{"choices":[{"message":{"content":"hi"}}],"usage":{"prompt_tokens":5}}`}, "add its price", 0, ErrUnavailable},
		"down after a turn":         {[]string{look, down}, "overloaded", 0.1, nil},
		"down, but not free":        {[]string{`{"choices":[{"finish_reason":"error"}],"usage":{"cost":0.1}}`}, "stopped in the middle", 0.1, nil},
		"the key ends in the talk":  {[]string{look, "401"}, "401", 0.1, nil},
		"the talk is too long":      {[]string{look, "400"}, "400", 0.1, triage.ErrUnfinished},
		"the talk is too large":     {[]string{look, "413"}, "413", 0.1, triage.ErrUnfinished},
		"the talk is not allowed":   {[]string{look, "403"}, "403", 0.1, triage.ErrUnfinished},
		"the talk cannot be worked": {[]string{look, "422"}, "422", 0.1, triage.ErrUnfinished},
	} {
		replies := tt.replies
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			reply := replies[0]
			replies = replies[1:]
			if status, err := strconv.Atoi(reply); err == nil {
				w.WriteHeader(status)
				return
			}
			_, _ = io.WriteString(w, reply)
		}))
		host, _ := provider(t, "")
		host.Config.Providers[0].URL = server.URL
		reply, err := (&Reader{host}).Ask(t.Context(), project(t), question(), 1)
		if err == nil || !strings.Contains(err.Error(), tt.want) || reply.CostUSD != tt.cost || len(replies) > 0 {
			t.Errorf("%s: $%v, %v, want %q", name, reply.CostUSD, err, tt.want)
		}
		for _, kind := range []error{ErrUnavailable, triage.ErrUnfinished} {
			if errors.Is(err, kind) != errors.Is(tt.kind, kind) {
				t.Errorf("%s: %v", name, err)
			}
		}
		server.Close()
	}
}
