package grade

import (
	"fmt"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/config"
)

// RegionNotes is what people wrote about one region where the project runs, as
// it was on the day the questions were made.
type RegionNotes struct {
	Name string `json:"name"`
	Text string `json:"text,omitempty"`
	// Deployments are the entries about this repository, and no others.
	Deployments []config.Service `json:"deployments,omitempty"`
}

// KnownRegions returns the texts about the regions in the form of the configuration
// that they came from.
func (f File) KnownRegions() []config.Region {
	var known []config.Region
	for _, region := range f.RegionNotes {
		known = append(known, config.Region{Name: region.Name, Facts: region.Text, Deployed: config.Deployments{Services: region.Deployments}})
	}
	return known
}

// checkRegionLabels checks that the agent hears about every region that a
// question has a label for, and that each has one label. Otherwise a typing error
// would count as a mistake of the agent. A file without texts about regions may
// have any label, because no agent is asked about them.
func (f File) checkRegionLabels(q Question) error {
	if len(f.RegionNotes) == 0 {
		return nil
	}
	for i, label := range q.Regions {
		if !slices.ContainsFunc(f.RegionNotes, func(known RegionNotes) bool { return strings.EqualFold(known.Name, label.Region) }) {
			return fmt.Errorf("region %q is not in region_notes: add it there, if only with its name, or leave out the label", label.Region)
		}
		if slices.ContainsFunc(q.Regions[:i], func(other Region) bool { return strings.EqualFold(other.Region, label.Region) }) {
			return fmt.Errorf("region %q has two labels", label.Region)
		}
	}
	return nil
}
