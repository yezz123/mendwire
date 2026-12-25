package dashboard

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/journal"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/report"
	"github.com/yezz123/mendwire/internal/scanner"
)

// Weakness is a problem in a project's own files, and the command that saw it.
type Weakness struct {
	journal.Weakness
	Folder string    `json:"folder,omitempty"`
	Run    string    `json:"run"`
	Seen   time.Time `json:"seen"`
	// Place is as in journal.Run.
	Place *journal.Place `json:"place,omitempty"`
}

// maxWeaknesses is how many the page and the terminal get, from this computer and
// from workflows.
const maxWeaknesses = 500

// allWeaknesses returns those that the commands of this computer know, and then
// those from workflows. Neither can say that one of the other is old.
func allWeaknesses(runs []journal.Run) (found []Weakness, cut bool) {
	here, there := split(runs)
	found, cut = weaknesses(here)
	more, also := weaknesses(there)
	return append(found, more...), cut || also
}

// weaknesses returns what is wrong in the files of each project now, the most
// severe first, and whether some are left out. The runs are the newest first. What
// a tool said before it looked at all files again is old. When it could not read
// all of them, nobody knows, so that stays.
func weaknesses(runs []journal.Run) (found []Weakness, cut bool) {
	found = []Weakness{}
	looked, known := map[string]bool{}, map[string]string{} // known has the command that saw it last
	for _, run := range runs {
		folders := map[string]string{}
		for _, repository := range run.Repositories {
			folders[repository.Name] = repository.Folder
		}
		listed, current := map[string]int{}, map[string]bool{}
		for _, one := range run.Weaknesses {
			listed[one.Repository]++
			project := one.Repository + "|" + folders[one.Repository]
			key := strings.Join([]string{project, one.ID(), one.Commit, one.File}, "|") // the line moves
			if looked[project+"|"+scanner.CheckOf(one.Weakness)] || cmp.Or(known[key], run.ID) != run.ID {
				continue
			}
			known[key], current[one.Repository] = run.ID, true
			if !strings.HasPrefix(one.URL, "https://") { // the page makes links from them
				one.URL = ""
			}
			found = append(found, Weakness{one, folders[one.Repository], run.ID, run.Started, run.Place})
		}
		for _, repository := range run.Repositories {
			left := listed[repository.Name] > 0 && repository.Weaknesses > listed[repository.Name]
			cut = cut || left && current[repository.Name]
			for _, tool := range repository.Looked {
				key := repository.Name + "|" + repository.Folder + "|" + tool
				cut = cut || left && !looked[key]
				looked[key] = true
			}
		}
	}
	slices.SortStableFunc(found, func(a, b Weakness) int {
		return cmp.Or(cmp.Compare(b.Severity, a.Severity), strings.Compare(a.Repository, b.Repository), strings.Compare(a.Folder, b.Folder), model.CompareWeaknesses(a.Weakness.Weakness, b.Weakness.Weakness))
	})
	if len(found) > maxWeaknesses {
		return found[:maxWeaknesses], true
	}
	return found, cut
}

// fromWeaknesses finds the projects with serious problems in their own files. No
// update solves them, so they wait for a person.
func fromWeaknesses(runs []journal.Run) []Blocker {
	found, _ := weaknesses(runs)
	found = slices.DeleteFunc(found, func(w Weakness) bool {
		return w.Severity < model.SeverityHigh && w.Severity != model.SeverityUnknown
	})
	var blockers []Blocker
	for len(found) > 0 {
		first := found[0]
		its := func(w Weakness) bool { return w.Repository == first.Repository && w.Folder == first.Folder }
		blocker := Blocker{
			Kind: FromFiles, Title: first.Repository, Text: report.Count(count(found, its), "serious problem") + " in the project's own files",
			Fix: "Look at them on the page Triage", Run: first.Run, Since: first.Seen,
		}
		if slices.ContainsFunc(found, func(w Weakness) bool { return its(w) && w.Tool == scanner.Gitleaks }) {
			blocker.Fix = "Revoke each secret where it was made. The page Triage says where they are"
		}
		blockers = append(blockers, blocker)
		found = slices.DeleteFunc(found, its)
	}
	return blockers
}
