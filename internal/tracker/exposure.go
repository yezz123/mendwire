package tracker

import "github.com/yezz123/mendwire/internal/triage"

// checkExposures looks up again what the answers in the issues say about regions.
// Somebody could have changed an issue, and the regions can be others now. It
// leaves out what no issue shows, so a new text about a region does not write
// every closed issue again. It also leaves out the late projects: a newer run knew
// a newer text.
func (t *Tracker) checkExposures(records map[string]*record, late map[string]bool) {
	regions := map[string][]triage.Region{}
	for _, state := range records {
		for i := range state.Answers {
			found := &state.Answers[i]
			if len(found.Exposure) == 0 || late[found.Repository] || !state.counts(*found) {
				continue
			}
			if _, known := regions[found.Repository]; !known { // a list can be long
				repository, _ := t.Config.Repository(found.Repository)
				regions[found.Repository] = triage.RegionsOf(t.Config, repository)
			}
			found.Exposure = found.CheckedExposure(regions[found.Repository])
		}
	}
}
