package llm

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/httpx"
)

// server answers with the given texts, one after the other, and keeps what it
// was asked.
func server(t *testing.T, answers ...string) (*Client, config.Model, *[]*http.Request, *[]string) {
	t.Helper()
	var requests []*http.Request
	var bodies []string
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		requests, bodies = append(requests, r), append(bodies, string(body))
		_, _ = w.Write([]byte(answers[min(len(bodies), len(answers))-1]))
	}))
	t.Cleanup(fake.Close)
	provider := config.Provider{Name: "test", URL: fake.URL + "/v1/", Prices: []config.Price{{Model: "priced", Input: 2, Output: 10}, {Model: "free"}}}
	return New(httpx.New("test"), provider, "sk-secret"), config.Model{Provider: provider, ID: "m"}, &requests, &bodies
}

func TestConversationSendsAnswersBackUnchanged(t *testing.T) {
	t.Parallel()
	signed := `{"role":"assistant","content":null,"reasoning_details":[{"type":"reasoning.encrypted","data":"abc"}],"tool_calls":[{"id":"c1","type":"function","function":{"name":"read_file","arguments":"{\"path\":\"a.py\"}"}}]}`
	client, model, requests, bodies := server(t,
		`{"choices":[{"message":`+signed+`,"finish_reason":"tool_calls"}],"usage":{"cost":0.01}}`,
		`{"choices":[{"message":{"role":"assistant","content":[{"type":"text","text":" Done"},{"type":"text","text":". "}]},"finish_reason":"stop"}],"usage":{"cost":0.02}}`)
	talk := client.Start(model, []Tool{{Name: "read_file", Description: "d", Parameters: json.RawMessage(`{"type":"object"}`)}}, System("be good"), User("go"))
	turn, err := talk.Next(t.Context())
	if err != nil || turn.CostUSD != 0.01 || len(turn.Calls) != 1 || turn.Calls[0] != (Call{"c1", "read_file", `{"path":"a.py"}`}) {
		t.Fatalf("%+v, %v", turn, err)
	}
	talk.Messages = append(talk.Messages, Output(turn.Calls[0], "1\timport \"x\""))
	if turn, err = talk.Next(t.Context()); err != nil || turn.Text != "Done." || turn.CostUSD != 0.02 {
		t.Fatalf("%+v, %v", turn, err)
	}
	first, second := (*requests)[0], (*requests)[1]
	if first.URL.Path != "/v1/chat/completions" || first.Header.Get("Authorization") != "Bearer sk-secret" {
		t.Errorf("%s %v", first.URL.Path, first.Header)
	}
	if id := first.Header.Get("X-Session-Id"); id == "" || id != second.Header.Get("X-Session-Id") {
		t.Error("both requests belong to one session")
	}
	for _, want := range []string{signed, `{"content":"1\timport \"x\"","role":"tool","tool_call_id":"c1"}`, `"tools":[{"type":"function","function":{"name":"read_file"`} {
		if !strings.Contains((*bodies)[1], want) {
			t.Errorf("missing %s in\n%s", want, (*bodies)[1])
		}
	}
}

func TestCostIsAlwaysKnown(t *testing.T) {
	t.Parallel()
	const message = `"choices":[{"message":{"role":"assistant","content":"hi"}}]`
	for name, tt := range map[string]struct {
		model, usage string
		want         float64
		problem      string
	}{
		"reported":                {"priced", `{"prompt_tokens":1000,"cost":0.5}`, 0.5, ""},
		"from the price":          {"priced", `{"prompt_tokens":100000,"completion_tokens":1000}`, 0.21, ""},
		"free":                    {"free", `null`, 0, ""},
		"free, and counted":       {"free", `{"prompt_tokens":1000}`, 0, ""},
		"reported as free":        {"other", `{"prompt_tokens":1000,"cost":0}`, 0, ""},
		"nobody says":             {"other", `{"prompt_tokens":1000}`, 0, "other: the provider does not say what the model costs; add its price"},
		"less than nothing":       {"other", `{"prompt_tokens":1000,"cost":-1}`, 0, "add its price"},
		"priced, but no usage":    {"priced", `null`, 0, "priced: the provider does not say how many tokens"},
		"priced, but no tokens":   {"priced", `{}`, 0, "how many tokens"},
		"your own key":            {"other", `{"cost":0,"cost_details":{"upstream_inference_cost":0.4}}`, 0.4, ""},
		"your own key, and a fee": {"other", `{"cost":0.02,"cost_details":{"upstream_inference_cost":0.4}}`, 0.4, ""},
		"your own key, silently":  {"priced", `{"prompt_tokens":100000,"completion_tokens":1000,"cost":0}`, 0.21, ""},
		"the gateway's key":       {"other", `{"cost":0.5,"cost_details":{"upstream_inference_cost":null}}`, 0.5, ""},
		"named as a part":         {"other", `{"cost":0.5,"cost_details":{"upstream_inference_cost":0.4}}`, 0.5, ""},
		"other details":           {"other", `{"cost":0.5,"cost_details":"none"}`, 0.5, ""},
	} {
		client, model, _, _ := server(t, `{`+message+`,"usage":`+tt.usage+`}`)
		model.ID = tt.model
		turn, err := client.Start(model, nil, User("go")).Next(t.Context())
		if turn.CostUSD != tt.want || (err == nil) != (tt.problem == "") || err != nil && !strings.Contains(err.Error(), tt.problem) {
			t.Errorf("%s: %+v, %v, want %q", name, turn, err, tt.problem)
		}
	}
}

func TestTokensAreCounted(t *testing.T) {
	t.Parallel()
	for usage, want := range map[string]Usage{
		`{"cost":0.1,"prompt_tokens":1000,"completion_tokens":20,"prompt_tokens_details":{"cached_tokens":800}}`: {Input: 1000, Cached: 800, Output: 20},
		`{"cost":0.1,"prompt_tokens":1000,"completion_tokens":20,"prompt_tokens_details":null}`:                  {Input: 1000, Output: 20},
		`{"cost":0.1,"prompt_tokens":10,"prompt_tokens_details":{"cached_tokens":800}}`:                          {Input: 10, Cached: 10},
		`{"cost":0.1,"prompt_tokens":10,"prompt_tokens_details":"none"}`:                                         {Input: 10},
		`{"cost":0.1,"prompt_tokens":-5,"completion_tokens":1e300}`:                                              {},
		`{"cost":0.1}`: {},
	} {
		for _, rest := range []string{`"choices":[{"message":{"content":"hi"}}]`, `"choices":[]`} { // also when it failed
			client, model, _, _ := server(t, `{`+rest+`,"usage":`+usage+`}`)
			if turn, _ := client.Start(model, nil, User("go")).Next(t.Context()); turn.Usage != want {
				t.Errorf("%s, %s: %+v, want %+v", rest, usage, turn.Usage, want)
			}
		}
	}
	sum := Usage{Input: 1, Cached: 2, Output: 3}
	if sum.Add(Usage{Input: 10, Cached: 20, Output: 30}); sum != (Usage{Input: 11, Cached: 22, Output: 33}) {
		t.Errorf("%+v", sum)
	}
}

func TestNextReportsWhatWentWrong(t *testing.T) {
	t.Parallel()
	const silent, broken = "m sent no answer", "m stopped in the middle of its answer" // the provider failed
	for answer, want := range map[string]string{
		`{"error":{"message":"No credits left","code":402}}`: silent + ": No credits left",
		`{"error":"Wrong key ghp_abcdefghijklmnopqrst"}`:     silent + ": Wrong key [removed]",
		`{"error":{"message":"Wrong key sk-secret"}}`:        silent + ": Wrong key [removed]",
		`{"choices":[],"usage":{"cost":0.1}}`:                silent,
		`{"choices":[{"message":{"content":"It was removed, so I"},"finish_reason":"error","error":{"message":"No room"}}]}`:                   broken + ": No room",
		`{"choices":[{"message":{"content":"It was removed, so I"},"finish_reason":"error"}],"error":{"message":"No room"}}`:                   broken + ": No room",
		`{"choices":[{"message":{"content":"It was removed, so I"},"finish_reason":"error"}],"usage":{"cost":0.1}}`:                            broken,
		`{"choices":[{"message":{"content":"It was removed, so I"},"finish_reason":null,"error":{"message":"No room"}}],"usage":{"cost":0.1}}`: broken + ": No room",
		`{"choices":[{"message":{"refusal":"I cannot help"}}],"usage":{"cost":0.1}}`:                                                           "refused to answer: I cannot help",
		`{"choices":[{"message":{"content":""},"finish_reason":"content_filter"}],"usage":{"cost":0.1}}`:                                       "refused to answer",
		`{"choices":[{"message":{"content":"half a sent"},"finish_reason":"length"}],"usage":{"cost":0.1}}`:                                    "was cut off",
		`{"choices":[{"message":"what"}],"usage":{"cost":0.1}}`:                                                                                "could not be read",
		`{"choices":[{"message":{"tool_calls":[{"id":"1","function":{"name":"x","arguments":{"a":1}}}]}}],"usage":{"cost":0.1}}`:               "",
		`{"choices":[{"message":{"content":"","tool_calls":[{"id":"1","function":{"name":"x","arguments":""}}]}}],"usage":{"cost":0.1}}`:       "",
		`{"choices":[{"message":{"tool_calls":[{"id":"1","function":{"name":"x"}}]},"error":null}],"error":null,"usage":{"cost":0.1}}`:         "",
	} {
		client, model, _, _ := server(t, answer)
		talk := client.Start(model, nil, User("go"))
		turn, err := talk.Next(t.Context())
		if strings.Contains(answer, `"cost":0.1`) != (turn.CostUSD == 0.1) {
			t.Errorf("%s: it cost $%v", answer, turn.CostUSD)
		}
		if want == "" {
			if err != nil || len(turn.Calls) != 1 || !json.Valid([]byte(turn.Calls[0].Arguments)) || len(talk.Messages) != 2 {
				t.Errorf("%s: %+v, %v", answer, turn, err)
			}
			continue
		}
		if err == nil || !strings.HasSuffix(err.Error(), want) && !strings.Contains(err.Error(), want+": ") || len(talk.Messages) != 1 {
			t.Errorf("%s: %v, want %q", answer, err, want)
		}
		if failed := strings.HasPrefix(want, silent) || strings.HasPrefix(want, broken); failed != (turn.Message == nil) {
			t.Errorf("%s: the message is %s", answer, turn.Message)
		}
	}
}

func TestOffersLeaveOutWhatCannotWork(t *testing.T) {
	t.Parallel()
	client, _, requests, _ := server(t, `{"data":[
		{"id":"z-good","context_length":128000,"supported_parameters":["temperature"],"pricing":{"prompt":"0.6e-6","completion":"0.0000022"},"providers":[{"tools":false},{"tools":true}],"architecture":{"output_modalities":["text"]}},
		{"id":"a-local"},
		{"id":"router-style","supported_parameters":["tools"],"pricing":{"prompt":"-1","completion":"?"}},
		{"id":"no-tools","providers":[{"tools":false}],"supported_parameters":["tools"]},
		{"id":"text-and-pictures","providers":[{"tools":true}],"architecture":{"output_modalities":["text","image"]}},
		{"id":"small","context_length":100000,"providers":[{"tools":true}]},
		{"id":"pictures","providers":[{"tools":true}],"architecture":{"output_modalities":["image"]}},
		{"id":"gone","providers":[{"tools":true}],"deactivated_at":"2026-01-01T00:00:00.000Z"},
		{"id":"leaving","providers":[{"tools":true}],"deactivated_at":"2027-01-01T00:00:00.000Z"}]}`)
	offers, err := client.Offers(t.Context(), time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, offer := range offers {
		names = append(names, offer.ID)
	}
	if got := strings.Join(names, " "); got != "a-local leaving router-style z-good" || (*requests)[0].URL.Path != "/v1/models" {
		t.Errorf("got %s", got)
	}
	if good := offers[3]; good.Input < 0.599 || good.Input > 0.601 || good.Output < 2.199 || good.Output > 2.201 || good.Context != 128000 || offers[0].Input != -1 || offers[2].Output != -1 {
		t.Errorf("%+v", offers)
	}
}
