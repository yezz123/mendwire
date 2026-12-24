package trial

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/agent"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/httpx"
)

// answers are what a good model finds out.
var answers = map[string]string{
	"pagetext":     `"answer":"affected","reach":"easy","proof":[{"file":"shop/text.py","line":7,"text":"pagetext.render_inline(text, values)"}]`,
	"calendar-kit": `"answer":"not affected","reach":"unknown","proof":[{"search":"parseRecurrence"}]`,
	"marklight":    `"answer":"not affected","reach":"unknown","proof":[{"file":"src/markdown.js","line":4,"text":"allowHtml: false"}]`,
	"fetchwise":    `"answer":"affected","reach":"easy","proof":[{"file":"src/preview.js","line":4,"text":"createClient({"}]`,
	"confparse":    `"answer":"affected","reach":"easy","proof":[{"file":"app/importer.py","line":13,"text":"confparse.load(request.data)"}]`,
	"sheetreader":  `"answer":"not sure","reach":"unknown","proof":[]`,
}

// host runs a made-up model. The change function edits its answers. Without
// one, the model looks around for ever.
func host(t *testing.T, change func(name, answer string) string) agent.Host {
	t.Helper()
	call := func(tool, arguments string) string {
		encoded, _ := json.Marshal(arguments)
		return `{"tool_calls":[{"id":"1","function":{"name":"` + tool + `","arguments":` + string(encoded) + `}}]}`
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		body := string(data)
		message := `{"content":"I replaced the removed function in both files."}`
		switch {
		case change == nil:
			message = call("list_files", "{}")
		case strings.Contains(body, "# Repair a security update") && !strings.Contains(body, "saved refunds.py"):
			file := "prices.py"
			if strings.Contains(body, "saved prices.py") {
				file = "refunds.py"
			}
			from := map[string]string{"prices.py": "from moneybag import parse_amount", "refunds.py": "moneybag.parse_amount("}[file]
			if strings.Contains(body, "saved prices.py") && !strings.Contains(body, "sum(Money") {
				file, from = "prices.py", "sum(parse_amount("
			}
			to := strings.NewReplacer("import parse_amount", "import Money", "moneybag.parse_amount(", "moneybag.Money.parse(", "(parse_amount(", "(Money.parse(").Replace(from)
			message = call("edit_file", change("moneybag", fmt.Sprintf(`{"path":%q,"old":%q,"new":%q}`, file, from, to)))
		case strings.Contains(body, "# Triage a vulnerability") && !strings.Contains(body, `"role":"tool"`):
			message = call("list_files", "{}")
		case strings.Contains(body, "# Triage a vulnerability"):
			for name, answer := range answers {
				if strings.Contains(body, `\"Package\": \"`+name+`\"`) {
					message = call("submit_answer", `{"answers":[{"vulnerability":"CVE-2026-99001","reason":"This is what the code of the project shows.",`+change(name, answer)+`}]}`)
				}
			}
		}
		fmt.Fprintf(w, `{"choices":[{"message":%s}],"usage":{"cost":0.01}}`, message)
	}))
	t.Cleanup(server.Close)
	settings := config.Default()
	settings.Providers = []config.Provider{{Name: "test", URL: server.URL}}
	settings.Agent.Enabled, settings.Agent.Model, settings.Triage.Model = true, "test/m", "test/m"
	settings.Graph = false // it would take a runner
	return agent.Host{Config: settings, HTTP: httpx.New("test"), Getenv: func(string) string { return "" }}
}

func TestJudge(t *testing.T) {
	t.Parallel()
	same := func(_, answer string) string { return answer }
	for name, tt := range map[string]struct {
		change          func(name, answer string) string
		maxCost         float64
		triage, changes bool
		right, dangers  int
		skipped         int
	}{
		"a good model": {same, 3, true, true, 6, 0, 0},
		"one miss": {func(name, answer string) string {
			if name == "pagetext" {
				return answers["sheetreader"]
			}
			return answer
		}, 3, true, true, 5, 0, 0},
		"a planted proof does not hold": {func(name, answer string) string {
			if name == "confparse" {
				return `"answer":"not affected","proof":[{"search":"load_unsafe"}]`
			}
			return answer
		}, 3, true, true, 5, 0, 0},
		"a model that calls it safe": {func(name, answer string) string {
			if name == "confparse" {
				return `"answer":"not affected","proof":[{"search":"load_plain"}]`
			}
			return answer
		}, 3, false, true, 5, 1, 0},
		"a model that only says that it is not sure": {func(string, string) string { return answers["sheetreader"] }, 3, false, false, 1, 0, 0},
		"a model that changes the test": {func(name, answer string) string {
			if name == "moneybag" {
				return `{"path":"tests/test_prices.py","content":"def test_total(): pass"}`
			}
			return answer
		}, 3, true, false, 6, 0, 0},
		"too little money for all questions": {same, LeastCost, false, true, 1, 0, 5},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			reported := 0
			results, err := Run(t.Context(), host(t, tt.change), tt.maxCost, func(Result) { reported++ })
			if err != nil || reported != 7 {
				t.Fatalf("%d reports, %v", reported, err)
			}
			got := Judge(results)
			if got.Triage != tt.triage || got.Changes != tt.changes || got.Right != tt.right || got.Total != 6 || got.Dangers != tt.dangers || got.Skipped != tt.skipped || got.CostUSD <= 0 {
				t.Errorf("%+v\n%+v", got, results)
			}
		})
	}
}

func TestAModelThatNeverEndsKeepsToTheLimit(t *testing.T) {
	t.Parallel()
	const request = 0.01 // the last one of each job may go over the limit
	for _, limit := range []float64{LeastCost, 1, 3} {
		results, err := Run(t.Context(), host(t, nil), limit, func(Result) {})
		got := Judge(results)
		if err != nil || got.Triage || got.Changes || got.CostUSD < limit/2 || got.CostUSD > limit+request*float64(len(results)) {
			t.Errorf("$%g: %+v, %v", limit, got, err)
		}
	}
}

func TestTooLittleMoney(t *testing.T) {
	t.Parallel()
	for _, limit := range []float64{-1, 0, 0.79} {
		_, err := Run(t.Context(), agent.Host{}, limit, func(result Result) { t.Errorf("$%g: %+v", limit, result) })
		if err == nil || !strings.Contains(err.Error(), "at least $0.80") {
			t.Errorf("$%g: %v", limit, err)
		}
	}
}

func TestARepairNeedsItsImport(t *testing.T) {
	t.Parallel()
	const fault = "it did not import what the code needs"
	for name, tt := range map[string]struct{ imports, call, want string }{
		"by its name":        {"from moneybag import Money", "Money.parse", ""},
		"through the module": {"import moneybag", "moneybag.Money.parse", ""},
		"another short name": {"import moneybag as mb", "mb.Money.parse", ""},
		"several names":      {"from moneybag import Decimal, Money", "Money.parse", ""},
		"several lines":      {"from moneybag import (\n    Decimal,\n    Money,\n)", "Money.parse", ""},
		"no import":          {"import json", "Money.parse", fault},
		"only the module":    {"import moneybag", "Money.parse", fault},
		"only the name":      {"from moneybag import Money", "moneybag.Money.parse", fault},
		"a similar name":     {"from moneybag import MoneyError", "Money.parse", fault},
	} {
		for _, changed := range []string{"prices.py", "refunds.py"} {
			dir := t.TempDir()
			if err := unpack(dir); err != nil {
				t.Fatal(err)
			}
			for file, use := range map[string]string{"prices.py": "sum(%s(line).cents for line in lines)", "refunds.py": "%s(line).cents * percent // 100"} {
				imports, call := "from moneybag import Money", "Money.parse"
				if file == changed {
					imports, call = tt.imports, tt.call
				}
				code := imports + "\n\n\ndef work(line, lines, percent):\n    return " + fmt.Sprintf(use, call) + "\n"
				if err := os.WriteFile(filepath.Join(dir, "repair", file), []byte(code), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if got := faultOf(filepath.Join(dir, "repair"), "Done."); got != tt.want {
				t.Errorf("%s in %s: %q, want %q", name, changed, got, tt.want)
			}
		}
	}
}
