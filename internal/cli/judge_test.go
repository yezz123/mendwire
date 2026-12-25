package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/triage"
)

// codeTools answers as Opengrep in Docker, and leaves the rest to the model.
type codeTools struct {
	fakeClaude
	report string
}

func (c *codeTools) Run(ctx context.Context, command execx.Command) (string, error) {
	if command.Name != "docker" {
		return c.fakeClaude.Run(ctx, command)
	}
	line, answer := command.String(), ""
	switch {
	case strings.HasPrefix(line, "docker build "):
		answer = codeImage + "\n"
	case strings.Contains(line, codeImage+" scan "):
		answer = c.report
	}
	_, err := io.WriteString(command.Stdout, answer)
	return "", err
}

func TestTriageDoubtsHarmlessCode(t *testing.T) {
	t.Parallel()
	const (
		harmless = `"place":1,"answer":"harmless","reason":"The page stops unless it is a number.","proof":[{"file":"shop.js","line":1,"text":"if (!isNumber(number)) return"}]`
		mistake  = `"place":1,"answer":"real","reason":"The export calls this without the check.","proof":[{"file":"export.js","line":1,"text":"find(request.query.number)"}]`
	)
	app, tools := newApp(t), &codeTools{report: `{"results":[{"check_id":"javascript-sql-injection","path":"/src/shop.js","start":{"line":2}}],"errors":[],"paths":{}}`}
	tools.answer, tools.doubt = harmless, mistake
	app.Runner = tools
	dir := project(t, map[string]string{"shop.js": "if (!isNumber(number)) return\ndb.query(`SELECT ${number}`)\n", "export.js": "find(request.query.number)\n"})
	config := settings(t, "version: 1\ntriage: {second_look: true}\n")
	contains(t, app.do(ExitOK, "triage", dir, "--code", "-c", config),
		"NOT SURE  opengrep/javascript-sql-injection in shop.js:2", "One says that this is harmless: The page stops unless it is a number.",
		"\n  A second agent does not agree, and has a proof. It says \"real\": The export calls this without the check.\n  its proof: export.js:1\n", "Cost: $0.30.")
	if len(tools.prompts) != 3 || !strings.Contains(tools.prompts[1], "The page stops unless") || !strings.Contains(tools.prompts[2], "The export calls this") {
		t.Errorf("prompts: %q", tools.prompts)
	}
	contains(t, app.do(ExitOK, "triage", dir, "--code", "-c", config, "--format", "json"), `"answer": "not sure"`, `"second_look": {`)

	tools.prompts = nil
	if text := app.do(ExitOK, "triage", dir, "--code"); len(tools.prompts) != 1 || strings.Contains(text, "second agent") {
		t.Errorf("without the setting, %d questions:\n%s", len(tools.prompts), text)
	}
}

func TestTriageJudgesTheCode(t *testing.T) {
	t.Parallel()
	const (
		place   = `{"check_id":"javascript-sql-injection","path":"/src/shop.js","start":{"line":2}}`
		unread  = `{"level":"warn","type":"Syntax error","path":"/src/new.js"}`
		answer  = `"place":1,"answer":"real","reason":"The number comes from the address.","proof":[{"file":"shop.js","line":1,"text":"const number = request.query.number"}]`
		nothing = "The rules found nothing in the project's own code"
	)
	accept := map[string]string{"mendwire.yml": "version: 1\nignore:\n  - id: opengrep/javascript-sql-injection\n    reason: only for us\n"}
	for name, tt := range map[string]struct {
		found, unread string
		files         map[string]string
		args          []string
		asked         int
		text          []string
	}{
		"a real one":      {place, "", nil, nil, 1, []string{"REAL  opengrep/javascript-sql-injection in shop.js:2", "The number comes from the address.", "proof: shop.js:1", "1 answered, 0 not answered. Cost: $0.10."}},
		"nothing":         {"", "", nil, nil, 0, []string{nothing + "."}},
		"an unread file":  {"", unread, nil, nil, 0, []string{nothing + ".", "1 file could not be checked completely"}},
		"an accepted one": {place, "", accept, nil, 0, []string{nothing + ", apart from 1 place accepted"}},
		"another ID":      {place, "", nil, []string{"--id", "opengrep/other"}, 0, []string{"No place in the project's own code matches --id."}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			app := newApp(t)
			tools := &codeTools{report: fmt.Sprintf(`{"results":[%s],"errors":[%s],"paths":{}}`, tt.found, tt.unread)}
			tools.answer = answer
			app.Runner = tools
			files := map[string]string{"shop.js": "const number = request.query.number\ndb.query(`SELECT ${number}`)\n", "new.js": "?\n"}
			maps.Copy(files, tt.files)
			args := append([]string{"triage", project(t, files), "--code"}, tt.args...)
			contains(t, app.do(ExitOK, args...), tt.text...)
			if len(tools.prompts) != tt.asked {
				t.Errorf("asked %d times, want %d", len(tools.prompts), tt.asked)
			}
			var got triageReport
			if err := json.Unmarshal([]byte(app.do(ExitOK, append(args, "--format", "json")...)), &got); err != nil || len(got.Code) != tt.asked || tt.asked == 1 && got.Code[0].Verdict != triage.Real {
				t.Errorf("as JSON: %+v, %v", got, err)
			}
		})
	}
}
