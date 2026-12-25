package model

import (
	"cmp"
	"strings"
)

// Weakness is a problem in a project's own files, such as a leaked secret. It
// has no CVE and no version to update to.
type Weakness struct {
	Tool     string   `json:"tool"`
	Rule     string   `json:"rule"`
	Title    string   `json:"title"`
	File     string   `json:"file"`
	Line     int      `json:"line,omitempty"`
	Severity Severity `json:"severity"`
	URL      string   `json:"url,omitempty"`
	// Commit is set for a problem that is only in an older commit. File and Line
	// are those in that commit.
	Commit string `json:"commit,omitempty"`
}

// ID names the rule, such as "zizmor/artipacked".
func (w Weakness) ID() string { return w.Tool + "/" + w.Rule }

// CompareWeaknesses orders weaknesses, the most severe first.
func CompareWeaknesses(a, b Weakness) int {
	return cmp.Or(cmp.Compare(b.Severity, a.Severity), strings.Compare(a.ID(), b.ID()), strings.Compare(a.File, b.File), cmp.Compare(a.Line, b.Line), strings.Compare(a.Commit, b.Commit))
}
