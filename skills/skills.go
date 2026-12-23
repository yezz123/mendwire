// Package skills holds the instructions for the agent, as files in the open
// Agent Skills format (https://agentskills.io). Every model gets the same text,
// so the files name no model, no vendor and no tool.
package skills

import (
	"embed"
	"fmt"
	"strings"
)

//go:embed */SKILL.md
var files embed.FS

// The skills that Mendwire uses.
const (
	Triage     = "triage-vulnerability"
	Repair     = "repair-update"
	Workaround = "write-workaround"
)

// Text returns the instructions of a skill, without the header that programs
// read.
func Text(name string) string {
	data, err := files.ReadFile(name + "/SKILL.md")
	if err != nil { // the files are part of the program
		panic(err)
	}
	_, text, found := strings.Cut(strings.TrimPrefix(string(data), "---\n"), "\n---\n")
	if !found {
		panic(fmt.Sprintf("skill %s has no header", name))
	}
	return strings.TrimSpace(text) + "\n"
}
