package agent

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/llm"
	"github.com/yezz123/mendwire/skills"
)

const guideTool = "read_guide"

// guideNote tells a model when a guide is worth its tokens, because every turn
// sends it again.
const guideNote = "Read one only when it fits the weak part or your doubt, and only once. Most work needs one or none. " +
	"The guides belong to your instructions, unlike the files of the project. They prove nothing about it."

// shelf holds the guides that fit the work. They come from Mendwire itself, and
// never from the project.
type shelf []skills.Guide

// shelf returns no guides when a model has to do without.
func (h Host) shelf(work job) shelf {
	if !h.Config.Guides || work.blind {
		return nil
	}
	return skills.Guides(work.skill)
}

// list says what each guide is for.
func (s shelf) list() string {
	var lines strings.Builder
	for _, guide := range s {
		fmt.Fprintf(&lines, "\n- %s: %s", guide.Name, guide.Description)
	}
	return lines.String()
}

func (s shelf) tools() []llm.Tool {
	if len(s) == 0 {
		return nil
	}
	return []llm.Tool{{Name: guideTool, Description: "Read a short guide by security engineers. " + guideNote + s.list(), Parameters: json.RawMessage(
		`{"type":"object","required":["name"],"properties":{"name":{"type":"string"}}}`)}}
}

// has reports whether a tool reads the guides.
func (s shelf) has(tool string) bool { return len(s) > 0 && tool == guideTool }

// do carries out a call and returns what the model sees.
func (s shelf) do(call llm.Call) string {
	var input struct{ Name string }
	if err := json.Unmarshal([]byte(call.Arguments), &input); err != nil {
		return failed + "the arguments are not the expected JSON: " + err.Error()
	}
	i := slices.IndexFunc(s, func(guide skills.Guide) bool { return guide.Name == input.Name })
	if i < 0 {
		return failed + fmt.Sprintf("there is no guide %q; the guides are:%s", input.Name, s.list())
	}
	return s[i].Text
}

// lay writes the guides into a new folder for Claude Code, which has no tool of
// Mendwire but can read files. It returns the folder and what the model has to
// know about it.
func (s shelf) lay() (dir, note string, err error) {
	if dir, err = os.MkdirTemp("", "mendwire-guides-"); err != nil {
		return "", "", err
	}
	// Claude Code compares paths after it has followed all links.
	resolved, err := filepath.EvalSymlinks(dir)
	for _, guide := range s {
		if err == nil {
			err = os.WriteFile(filepath.Join(resolved, guide.Name+".md"), []byte(guide.Text), 0o600)
		}
	}
	if err != nil {
		_ = os.RemoveAll(dir)
		return "", "", err
	}
	return resolved, fmt.Sprintf("\n## Guides\n\nThe folder %s has short guides by security engineers, one file for each, such as %s.md. %s\n%s\n",
		resolved, s[0].Name, guideNote, s.list()), nil
}
