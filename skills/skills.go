// Package skills holds the instructions for the agent, as files in the open
// Agent Skills format (https://agentskills.io). Every model gets the same text,
// so the files name no model, no vendor and no tool.
package skills

import (
	"embed"
	"fmt"
	"slices"
	"strings"

	"github.com/goccy/go-yaml"
)

// The notice has the licenses of the guides, which ask to be in every copy.
//
//go:embed */SKILL.md guides/*/SKILL.md guides/NOTICE.md
var files embed.FS

// The skills that Mendwire uses.
const (
	Triage      = "triage-vulnerability"
	Repair      = "repair-update"
	Workaround  = "write-workaround"
	Judge       = "judge-code"
	SecondLook  = "second-look"
	DoubtCode   = "doubt-code"
	ShowMistake = "show-mistake"
	RepairCode  = "repair-code"
	Plan        = "plan-run"
	Review      = "answer-review"
	ListEntries = "list-entries"
	CheckAccess = "check-access"
	DoubtAccess = "doubt-access"
)

// Doubts reports whether a skill is for a second agent, which tries to prove another
// one wrong. It must not know what the first one knew.
func Doubts(skill string) bool {
	return slices.Contains([]string{SecondLook, DoubtCode, DoubtAccess}, skill)
}

// Text returns the instructions of a skill, without the header that programs
// read.
func Text(name string) string {
	_, text := read(name)
	return text
}

// Guide is a short text about one kind of problem, which an agent reads only when
// it needs it. Most guides are based on skills of Cloudflare and Trail of Bits;
// guides/NOTICE.md has their licenses.
type Guide struct {
	Name string
	// Description says when to read it.
	Description string
	Text        string
}

// guides lists what each skill offers, the most common first.
var guides = map[string][]string{
	Triage: {
		"check-injection", "check-browser-code", "check-sign-in-and-http", "check-denial-of-service", "check-native-code",
		"doubt-the-answer",
	},
	SecondLook: {
		"check-injection", "check-browser-code", "check-sign-in-and-http", "check-denial-of-service", "check-native-code",
		"doubt-the-answer",
	},
	Judge:       {"check-injection", "check-browser-code", "check-sign-in-and-http", "check-ai-use", "doubt-the-answer"},
	Repair:      {"find-every-case"},
	Workaround:  {"find-every-case", "check-the-change"},
	Review:      {"find-every-case", "check-the-change"},
	ShowMistake: {"check-injection", "check-browser-code", "check-sign-in-and-http", "check-ai-use"},
	RepairCode:  {"find-every-case", "check-the-change"},
	DoubtCode:   {"check-injection", "check-browser-code", "check-sign-in-and-http", "check-ai-use", "doubt-the-answer"},
	CheckAccess: {"check-sign-in-and-http"},
	DoubtAccess: {"check-sign-in-and-http", "doubt-the-answer"},
}

// Guides returns the guides for the work of a skill. They are part of the program,
// so no project can add or change one.
func Guides(skill string) []Guide {
	var offered []Guide
	for _, name := range guides[skill] {
		header, text := read("guides/" + name)
		var fields struct{ Description string }
		if err := yaml.Unmarshal([]byte(header), &fields); err != nil {
			panic(fmt.Sprintf("guide %s: %v", name, err))
		}
		offered = append(offered, Guide{name, fields.Description, text})
	}
	return offered
}

// read returns the two parts of a file.
func read(folder string) (header, text string) {
	data, err := files.ReadFile(folder + "/SKILL.md")
	if err != nil { // the files are part of the program
		panic(err)
	}
	header, text, found := strings.Cut(strings.TrimPrefix(string(data), "---\n"), "\n---\n")
	if !found {
		panic(fmt.Sprintf("skill %s has no header", folder))
	}
	return header, strings.TrimSpace(text) + "\n"
}
