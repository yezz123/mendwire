// Package rules holds the rules that find mistakes in the code of a project.
// They are part of the program, so no project can add, change or switch off one.
//
// The folder mendwire has our own rules: one file for each language, and one for
// the agents that work on a project. The folder gitlab has rules of GitLab that
// say little about code without a mistake; gitlab/NOTICE.md has their license.
package rules

import (
	"embed"
	"io/fs"
)

// The notice has the license of the rules, which asks to be in every copy.
//
//go:embed mendwire/*.yml gitlab
var files embed.FS

// Files returns the rules, in the format of Opengrep.
func Files() fs.FS { return files }
