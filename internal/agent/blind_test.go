package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/triage"
)

func TestABlindReaderHasNoTools(t *testing.T) {
	t.Parallel()
	answer := in{"answers": []in{{"vulnerability": "CVE-1", "answer": "affected", "reach": "unknown", "reason": "It is probably used.", "proof": []in{}}}}
	host, bodies := provider(t, calls(submitTool, answer))
	reply, err := (&BlindReader{host}).Ask(t.Context(), project(t), question(), 5)
	if err != nil || len(reply.Answers) != 1 || reply.Answers[0].Verdict != triage.Affected || len(*bodies) != 1 {
		t.Fatalf("%+v, %v, %d requests", reply, err, len(*bodies))
	}
	body := (*bodies)[0]
	for _, tool := range []string{listTool, searchTool, readTool, editTool, writeTool, guideTool} {
		if strings.Contains(body, `"name":"`+tool+`"`) {
			t.Errorf("the model is offered %s", tool)
		}
	}
	if !strings.Contains(body, `"name":"submit_answer"`) {
		t.Errorf("the model cannot hand in an answer:\n%s", body)
	}
}

func TestABlindReaderNeedsAProvider(t *testing.T) {
	t.Parallel()
	runner := &fakeRunner{installed: true}
	host, _ := provider(t, says(""))
	host.Runner = runner
	host.Config.Triage.Model = "claude-sonnet-4-5"
	_, err := (&BlindReader{host}).Ask(t.Context(), project(t), question(), 5)
	if err == nil || !strings.Contains(err.Error(), "its provider") {
		t.Errorf("error = %v", err)
	}
	if runner.got.Name != "" {
		t.Errorf("Claude Code was started: %+v", runner.got)
	}
}

func TestABlindReaderSaysBeforeTheFirstQuestionWhyItCannotRun(t *testing.T) {
	t.Parallel()
	host, bodies := provider(t, says(""))
	if err := (&BlindReader{host}).Ready(); err != nil {
		t.Errorf("it is ready, but Ready says %v", err)
	}
	noKey := host
	noKey.Getenv = func(string) string { return "" }
	works := host
	works.Runner, works.Config.Triage.Model = &fakeRunner{installed: true}, "claude-sonnet-4-5"
	for want, host := range map[string]Host{"is not set": noKey, "its provider": works} {
		if err := (&BlindReader{host}).Ready(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("error = %v, want %q", err, want)
		}
	}
	if len(*bodies) != 0 {
		t.Errorf("Ready asked the model %d times", len(*bodies))
	}
}

func TestABlindReaderCannotReadWhateverToolItCalls(t *testing.T) {
	t.Parallel()
	answer := in{"answers": []in{{"vulnerability": "CVE-1", "answer": "not sure", "reach": "unknown", "reason": "I cannot see the project.", "proof": []in{}}}}
	for _, tool := range []string{readTool, listTool, searchTool, editTool, writeTool, "Bash"} {
		host, bodies := provider(t, calls(tool, in{"path": "a.py", "text": "old", "old": "old()", "new": "new()", "content": "x"}), calls(submitTool, answer))
		dir := project(t)
		reply, err := (&BlindReader{host}).Ask(t.Context(), dir, question(), 5)
		if err != nil || len(reply.Answers) != 1 || len(*bodies) != 2 {
			t.Fatalf("%s: %+v, %v, %d requests", tool, reply, err, len(*bodies))
		}
		if second := (*bodies)[1]; !strings.Contains(second, `"content":"error: there is no such tool","role":"tool"`) {
			t.Errorf("%s: the second request is\n%s", tool, second)
		}
		if code, _ := os.ReadFile(filepath.Join(dir, "a.py")); string(code) != "old()\n" {
			t.Errorf("%s: a.py = %q", tool, code)
		}
	}
}
