package agent

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/yezz123/mendwire/internal/codemap"
	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/journal"
	"github.com/yezz123/mendwire/internal/llm"
	"github.com/yezz123/mendwire/internal/redact"
)

// These tools answer from a map of the code. Their names start like those of a
// team, which has its own.
const (
	outlineTool = journal.MapTool + "outline"
	callersTool = journal.MapTool + "callers"
)

// mapNote tells a model when to use the map, because the skills do not know it.
const mapNote = `
The tools that start with ` + journal.MapTool + ` read a map of the code, which saves
reading whole files. Find the use of a package with ` + searchTool + ` first. Then ask
the map which lines of a file you need, and what calls them, and read only those
lines with from and to.

The map can miss code, and a project can hide files from it. That it shows
nothing proves nothing. Never conclude from it that a project is not affected.
`

// caution follows every answer, because an empty one looks like a result.
const caution = "The map can miss code. What it does not show proves nothing: check with " + searchTool + "."

// noMap is the answer when there is none.
const noMap = failed + "there is no map of this project; use " + searchTool

// atlas answers questions about the code of a project from a map. Graphify draws
// it when the model asks for the first time.
type atlas struct {
	runner execx.Runner
	dir    string
	space  *workspace

	drawn   *codemap.Map
	missing bool // it cannot be drawn
	answers int  // how many came from the map
}

// atlas returns nil when a model has to do without a map.
func (h Host) atlas(work job, space *workspace) *atlas {
	if !h.Config.Graph || work.blind || !h.Runner.Available(codemap.Program) {
		return nil
	}
	return &atlas{runner: h.Runner, dir: work.dir, space: space}
}

func (*atlas) tools() []llm.Tool {
	return []llm.Tool{
		{Name: outlineTool, Description: "List the functions and classes of a file with their lines, without the code. Use it before you read a long file.", Parameters: json.RawMessage(
			`{"type":"object","required":["path"],"properties":{"path":{"type":"string"}}}`)},
		{Name: callersTool, Description: "Show the code that calls a function, or uses a class or a file, with the lines of each caller. An empty answer proves nothing.", Parameters: json.RawMessage(
			`{"type":"object","required":["name"],"properties":{"name":{"type":"string","description":"A name from the code, or \"path::name\" when several files have it."}}}`)},
	}
}

// has reports whether a tool belongs to the map.
func (a *atlas) has(tool string) bool {
	return a != nil && (tool == outlineTool || tool == callersTool)
}

// do carries out a call and returns what the model sees.
func (a *atlas) do(ctx context.Context, call llm.Call) string {
	var input struct{ Path, Name string }
	if err := json.Unmarshal([]byte(call.Arguments), &input); err != nil {
		return failed + "the arguments are not the expected JSON: " + err.Error()
	}
	if call.Name == outlineTool { // a closed file stays closed, also its names
		name, err := a.space.inside(input.Path)
		if err != nil {
			return failed + err.Error()
		}
		input.Path = name
	}
	if a.drawn == nil && !a.missing {
		drawn, err := codemap.Draw(ctx, a.runner, a.dir)
		a.drawn, a.missing = drawn, err != nil
	}
	if a.missing {
		return noMap
	}
	var output string
	var err error
	if call.Name == outlineTool {
		output, err = a.drawn.Outline(input.Path)
	} else {
		output, err = a.drawn.Callers(input.Name, hidden)
	}
	if err != nil {
		return failed + err.Error() + "; check with " + searchTool
	}
	a.answers++
	return strings.TrimSpace(redact.Text(output)) + "\n\n" + caution
}

// changed forgets the map, whose lines are wrong after a change.
func (a *atlas) changed() {
	if a != nil {
		a.drawn = nil
	}
}
