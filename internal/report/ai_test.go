package report

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/aiuse"
)

func TestTheListOfAI(t *testing.T) {
	t.Parallel()
	places := []aiuse.Place{{File: "a.ts", Line: 1}, {File: "b|.ts", Line: 2}, {File: "c.ts"}, {File: "d.ts", Line: 4}, {File: "e.ts", Line: 5}}
	with := Report{Target: "demo", AI: &aiuse.List{Read: 7, Uses: []aiuse.Use{
		{Kind: aiuse.Provider, Name: "OpenAI", Places: places},
		{Kind: aiuse.Server, Name: "files", Detail: "starts npx @acme/files", AnyVersion: true, Places: []aiuse.Place{{File: ".mcp.json", Line: 3}}},
		{Kind: aiuse.Agent, Name: hostile, Places: []aiuse.Place{{File: hostile}}},
	}}}
	table := render(t, "table", with)
	requireContains(t, table, aiHeading, "OpenAI", "a.ts:1, b|.ts:2, c.ts and 2 more files", ".mcp.json:3, starts npx @acme/files, in any version")
	markdown := render(t, "markdown", with)
	requireContains(t, markdown, "### "+aiHeading, "| provider | OpenAI |", "| tool server | files |", "in any version")
	for _, text := range []string{table, markdown} {
		if strings.Contains(text, "\x1b") || strings.Contains(text, "\u202e") {
			t.Errorf("text from outside is not harmless:\n%s", text)
		}
	}
	if strings.Contains(strings.ReplaceAll(markdown, Code(hostile), ""), "<img") { // it is harmless as code

		t.Errorf("text from outside is HTML:\n%s", markdown)
	}
	var written struct{ AI *aiuse.List }
	if err := json.Unmarshal([]byte(render(t, "json", with)), &written); err != nil || written.AI == nil || len(written.AI.Uses) != 3 || len(written.AI.Uses[0].Places) != 5 {
		t.Errorf("the JSON has %+v, %v", written.AI, err)
	}

	without := Report{Target: "demo", AI: &aiuse.List{Read: 7}}
	for _, format := range []string{"table", "markdown"} {
		requireContains(t, render(t, format, without), "Mendwire knows no AI in this project. It searched 7 files.")
	}
	requireContains(t, render(t, "json", without), `"uses": []`)
	for _, format := range []string{"table", "markdown", "json"} {
		if text := render(t, format, Report{Target: "demo"}); strings.Contains(text, "AI") || strings.Contains(text, `"ai"`) {
			t.Errorf("nobody asked for a list:\n%s", text)
		}
	}
}
