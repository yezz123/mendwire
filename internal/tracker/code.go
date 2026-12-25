package tracker

import (
	"fmt"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/publish"
	"github.com/yezz123/mendwire/internal/report"
)

// codeRepair is what an agent made for the places where one rule finds a mistake in
// one file. It is a pull request, or for a public repository only the change.
type codeRepair struct {
	Rule   string `json:"rule"`
	File   string `json:"file"`
	URL    string `json:"url,omitempty"`
	Change string `json:"change,omitempty"`
}

const (
	// maxCodeRepairs is how many repairs an issue lists.
	maxCodeRepairs = 20
	// maxChanges is how long the changes in an issue may be together. Each one is in
	// the text and in the record.
	maxChanges = maxList / 4
)

// codeRepairs returns the repairs for what is still there. A later run does not make
// the same one again, so those that it says nothing about stay.
func codeRepairs(repository string, found []model.Weakness, published []publish.Result, earlier []codeRepair) []codeRepair {
	var all []codeRepair
	for _, made := range published {
		if made.Repository != repository || made.Code == nil {
			continue
		}
		earlier = slices.DeleteFunc(slices.Clone(earlier), func(r codeRepair) bool {
			return r.Rule == made.Code.Rule && r.File == made.Code.File && (made.URL != "" || made.Change != "")
		})
		one := codeRepair{Rule: made.Code.Rule, File: made.Code.File, Change: made.Change}
		if !made.Closed {
			one.URL = made.URL
		}
		if one.URL != "" || one.Change != "" {
			all = append(all, one)
		}
	}
	all = slices.DeleteFunc(append(all, earlier...), func(r codeRepair) bool {
		return !slices.ContainsFunc(found, func(w model.Weakness) bool { return w.Rule == r.Rule && w.File == r.File })
	})
	all = all[:min(len(all), maxCodeRepairs)]
	room := maxChanges
	return slices.DeleteFunc(all, func(r codeRepair) bool {
		room -= len(r.Change)
		return r.Change != "" && room < 0
	})
}

// size is how much of the issue the repairs need.
func (r weaknessRecord) size() (sum int) {
	for _, repair := range r.Repairs {
		sum += 2 * len(repair.Change)
	}
	return sum
}

func (r weaknessRecord) repairText() string {
	if len(r.Repairs) == 0 {
		return ""
	}
	var pulls, changes strings.Builder
	for _, repair := range r.Repairs {
		what := fmt.Sprintf("%s in %s", report.Code(repair.Rule), report.Code(repair.File))
		if repair.URL != "" {
			fmt.Fprintf(&pulls, "- %s for %s\n", report.Link("Draft pull request", repair.URL), what)
			continue
		}
		fmt.Fprintf(&changes, "\n<details><summary>A repair for %s in %s</summary>\n\n%s\n\n</details>\n", report.Escape(repair.Rule), report.Escape(repair.File), report.Block("diff", repair.Change))
	}
	var out strings.Builder
	out.WriteString("\n### Repairs\n\nAn agent wrote these, each with a test that fails without the change. Read every line before you use one.\n")
	if pulls.Len() > 0 {
		out.WriteString("\n" + pulls.String())
	}
	if changes.Len() > 0 {
		fmt.Fprintf(&out, "\n%s is public, so these have no pull request, which would show the weak spot. The tests pass with each change. Save it as a file and use `git apply`.\n%s",
			report.Escape(r.Project.Repository), changes.String())
	}
	return out.String()
}
