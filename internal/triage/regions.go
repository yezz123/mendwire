package triage

import (
	"cmp"
	"slices"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/redact"
)

// Region is what people wrote about one place where the project runs. It counts
// for the exposure there and for nothing else.
type Region struct {
	Name string
	Text string `json:",omitempty"`
	// Deployments lists what of the project runs there.
	Deployments []Deployment `json:",omitempty"`
}

// Deployment is one entry of that list.
type Deployment struct {
	ID          string
	Path        string `json:",omitempty"`
	Environment string
	// Public says whether anybody can reach it. It is nil when nobody knows.
	Public *bool  `json:",omitempty"`
	Proof  string `json:",omitempty"`
}

// RegionsOf returns what the configuration says about the regions of a
// repository, as the agent reads it. The order in the files makes no difference,
// so moving a line there asks nothing again.
func RegionsOf(cfg config.Config, repository config.Repository) []Region {
	return RegionsFrom(cfg.RegionsOf(repository))
}

// RegionsFrom returns regions as the agent reads them. Their services must all be
// about its repository.
func RegionsFrom(all []config.Region) []Region {
	var regions []Region
	for _, known := range all {
		region := Region{Name: known.Name, Text: known.Facts}
		for _, service := range known.Deployed.Services {
			region.Deployments = append(region.Deployments, Deployment{service.ID, service.Path, service.Environment, service.Public, service.Proof})
		}
		slices.SortFunc(region.Deployments, func(a, b Deployment) int { return cmp.Compare(a.ID, b.ID) })
		regions = append(regions, region)
	}
	return withoutKeys(regions)
}

// withoutKeys hides the credentials in what people wrote about regions.
func withoutKeys(regions []Region) []Region {
	regions = slices.Clone(regions)
	for i := range regions {
		region := &regions[i]
		region.Text, region.Deployments = redact.Text(region.Text), slices.Clone(region.Deployments)
		for j := range region.Deployments {
			entry := &region.Deployments[j]
			entry.ID, entry.Path, entry.Environment, entry.Proof = redact.Text(entry.ID), redact.Text(entry.Path), redact.Text(entry.Environment), redact.Text(entry.Proof)
		}
	}
	return regions
}

// withoutProofs returns the regions as they count for the basis. The question
// keeps its own.
func withoutProofs(regions []Region) []Region {
	regions = slices.Clone(regions)
	for i := range regions {
		regions[i].Deployments = slices.Clone(regions[i].Deployments)
		for j := range regions[i].Deployments {
			regions[i].Deployments[j].Proof = ""
		}
	}
	return regions
}
