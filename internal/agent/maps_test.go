package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/execx"
)

// cartographer plays Graphify. It draws the map of a project whose a.py calls
// old() in main().
type cartographer struct {
	drawn *int
	fails bool
	gone  bool // it is not installed
}

func (c cartographer) Available(string) bool { return !c.gone }

func (c cartographer) Run(_ context.Context, command execx.Command) (string, error) {
	*c.drawn++
	if c.fails {
		return "", errors.New("no")
	}
	const drawn = `{"nodes":[
		{"id":"old","label":"old()","source_file":"a.py","source_location":"L1"},
		{"id":"main","label":"main()","source_file":"a.py","source_location":"L5"},
		{"id":"key","label":"load_key()","source_file":".env","source_location":"L1"}
	],"links":[{"source":"main","target":"old","relation":"calls","source_file":"a.py","source_location":"L6"},
		{"source":"key","target":"old","relation":"calls","source_file":".env","source_location":"L2"}]}`
	folder := filepath.Join(command.Dir, "graphify-out")
	return "", errors.Join(os.Mkdir(folder, 0o700), os.WriteFile(filepath.Join(folder, "graph.json"), []byte(drawn), 0o600))
}

// heard returns the outputs of the tools that the model saw.
func heard(t *testing.T, bodies []string) string {
	t.Helper()
	var request struct {
		Messages []struct{ Role, Content string }
	}
	if err := json.Unmarshal([]byte(bodies[len(bodies)-1]), &request); err != nil {
		t.Fatal(err)
	}
	var outputs []string
	for _, message := range request.Messages {
		if message.Role == "tool" {
			outputs = append(outputs, message.Content)
		}
	}
	return strings.Join(outputs, "\n---\n")
}

func TestOneAgentAsksTheMap(t *testing.T) {
	t.Parallel()
	drawn := 0
	host, bodies := provider(
		t,
		calls(outlineTool, in{"path": "a.py"}), calls(callersTool, in{"name": "old"}), calls(outlineTool, in{"path": ".env"}), calls(callersTool, in{"name": "gone"}),
		calls(submitTool, in{"answers": []in{}}), calls(readTool, in{"path": "a.py", "from": 1, "to": 1}), calls(submitTool, in{"answers": []in{}}),
	)
	host.Runner, host.Trace = cartographer{drawn: &drawn}, &Trace{}
	if _, err := (&Reader{host}).Ask(t.Context(), project(t), question(), 5); err != nil {
		t.Fatal(err)
	}
	want := strings.Join([]string{
		"1-4\told\n5 to the end\tmain\n\n" + caution,
		"old, a.py lines 1-4:\n  a.py:6 main calls it (lines 5 to the end)\n\n" + caution,
		failed + ".env may hold passwords or keys, so it stays closed",
		failed + `the map does not show "gone"; check with ` + searchTool,
		refused + "nothing was read yet", // a map alone is not enough for an answer
		"1\told()\n",
	}, "\n---\n")
	if got := heard(t, *bodies); got != want {
		t.Errorf("the model heard\n%s\nwant\n%s", got, want)
	}
	if first := (*bodies)[0]; !strings.Contains(first, `"name":"graph_outline"`) || !strings.Contains(first, "Never conclude from it that a project is not affected") {
		t.Errorf("the model does not know the map:\n%s", first)
	}
	if runs := host.Trace.Runs(); drawn != 1 || len(runs) != 1 || runs[0].GraphMaps != 2 {
		t.Errorf("drawn %d times, %+v", drawn, runs)
	}
}

func TestAgentsWorkWithoutAMap(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		runner cartographer
		off    bool
		tools  bool
		says   string
	}{
		"turned off":    {off: true, says: `there is no tool "graph_callers"`},
		"not installed": {runner: cartographer{gone: true}, says: `there is no tool "graph_callers"`},
		"it fails":      {runner: cartographer{fails: true}, tools: true, says: strings.TrimPrefix(noMap, failed)},
	} {
		drawn := 0
		tt.runner.drawn = &drawn
		host, bodies := provider(t, calls(callersTool, in{"name": "old"}), calls(callersTool, in{"name": "old"}), calls(readTool, in{"path": "a.py"}), calls(submitTool, in{"answers": []in{}}))
		host.Runner, host.Config.Graph = tt.runner, !tt.off
		if _, err := (&Reader{host}).Ask(t.Context(), project(t), question(), 5); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if offered := strings.Contains((*bodies)[0], `"name":"graph_callers"`); offered != tt.tools || strings.Count(heard(t, *bodies), tt.says) != 2 || drawn > 1 {
			t.Errorf("%s: offered %t, drawn %d times, heard\n%s", name, offered, drawn, heard(t, *bodies))
		}
	}
}

func TestAChangeNeedsANewMap(t *testing.T) {
	t.Parallel()
	drawn := 0
	host, _ := provider(
		t, calls(outlineTool, in{"path": "a.py"}), calls(outlineTool, in{"path": "a.py"}),
		calls(editTool, in{"path": "a.py", "old": "old()", "new": "new()"}), calls(outlineTool, in{"path": "a.py"}), says("Done."),
	)
	host.Runner = cartographer{drawn: &drawn}
	work := task(t)
	work.Dir = project(t)
	if _, err := (&Agent{host}).Run(t.Context(), work); err != nil || drawn != 2 {
		t.Errorf("drawn %d times, %v", drawn, err)
	}
}
