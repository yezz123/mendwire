package journal

import (
	"io"
	"path"
	"time"
)

// Place is where a command ran that did not run on this computer.
type Place struct {
	Repository string `json:"repository"` // whose workflow it was
	URL        string `json:"url"`        // of the run of the workflow
}

// Named reports whether a file has the name of a journal.
func Named(file string) bool { return fileName.MatchString(path.Base(file)) }

// Read reads a journal that another computer wrote between two times, and that is
// complete now. The code of a project may have changed it, so what it says is
// text and numbers, and nothing else: it cannot choose its id or its place, name a
// folder of this computer, or lead a person to a page.
func Read(from io.Reader, id string, place Place, first, last time.Time) (Run, error) {
	var seen time.Time
	run, err := read(from, func(e Entry) bool {
		if e.Time.Before(first) || e.Time.After(last) {
			return false
		}
		if e.Time.After(seen) {
			seen = e.Time.UTC()
		}
		return true
	})
	if err != nil {
		return Run{}, err
	}
	run.ID, run.Place, run.Start.Folder = id, &place, ""
	if run.State == Running {
		run.stop(seen)
	}
	for i := range run.Repositories {
		run.Repositories[i].Folder = ""
	}
	for i := range run.Weaknesses {
		run.Weaknesses[i].URL = ""
	}
	for i := range run.Pulls {
		run.Pulls[i].URL = ""
	}
	return run, nil
}
