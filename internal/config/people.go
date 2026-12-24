package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// Organization holds what people know about all repositories.
type Organization struct {
	// Notes is a file with that, next to the configuration. Facts is its text.
	Notes string `yaml:"notes"`
	Facts string `yaml:"-"`
}

// Region is a place where repositories are deployed, such as a country or a
// data center. Both files are next to the configuration.
type Region struct {
	Name string `yaml:"name"`
	// Notes is a file with what people know about the region. Facts is its text.
	Notes string `yaml:"notes"`
	Facts string `yaml:"-"`
	// Deployments is a file with what is deployed there. Deployed is what it
	// says.
	Deployments string      `yaml:"deployments"`
	Deployed    Deployments `yaml:"-"`
}

// Deployments is a file that lists what is deployed in a region.
type Deployments struct {
	// Made is the day on which somebody wrote the list, such as 2026-12-24.
	Made     string    `json:"made"`
	Services []Service `json:"services"`
}

// Service is one entry of such a list: a repository, or a folder of it, that
// runs in an environment.
type Service struct {
	ID          string `json:"id"`
	Repository  string `json:"repository,omitempty"`
	Path        string `json:"path,omitempty"`
	Environment string `json:"environment"`
	// Public says whether anybody can reach it. It is nil when nobody knows.
	Public *bool `json:"public,omitempty"`
	// Proof says where somebody saw that.
	Proof string `json:"proof,omitempty"`
}

const (
	maxText        = 8_000     // bytes of the text about the organization or a region
	maxDeployments = 1_000_000 // bytes of a file with deployments
	maxServiceID   = 100       // characters, because an issue shows it
	// maxRegions is how many bytes the agent reads about the regions of one
	// repository, with every question.
	maxRegions = 60_000
)

var regionPattern = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// RegionsOf returns the regions of a repository by name. Each of them lists only
// the services of this repository.
func (c Config) RegionsOf(repository Repository) []Region {
	var regions []Region
	for _, region := range c.Regions {
		if !slices.Contains(repository.Regions, region.Name) {
			continue
		}
		var own []Service
		for _, service := range region.Deployed.Services {
			if strings.EqualFold(service.Repository, repository.Name) {
				own = append(own, service)
			}
		}
		region.Deployed.Services = own
		regions = append(regions, region)
	}
	slices.SortFunc(regions, func(a, b Region) int { return strings.Compare(a.Name, b.Name) })
	return regions
}

// readPeople loads the files with what people know about the organization and
// the regions into the configuration.
func readPeople(c *Config, dir string) error {
	var found problems
	var err error
	c.Organization.Facts, err = readText(dir, c.Organization.Notes, maxText)
	found.check(err == nil, "organization: notes: %w", err)
	for i := range c.Regions {
		region := &c.Regions[i]
		region.Facts, err = readText(dir, region.Notes, maxText)
		found.check(err == nil, "regions[%d]: notes: %w", i, err)
		region.Deployed, err = readDeployments(dir, region.Deployments)
		found.check(err == nil, "regions[%d]: deployments: %w", i, err)
	}
	for i, repository := range c.Repositories {
		size := sizeOf(c.RegionsOf(repository))
		found.check(size <= maxRegions, "repositories[%d]: regions: the agent would read %d bytes about them with every question, and the limit is %d", i, size, maxRegions)
	}
	return errors.Join(found...)
}

// sizeOf returns how many bytes the agent reads about regions. It reads a list of
// triage.Region, one level inside its task.
func sizeOf(regions []Region) int {
	type read struct {
		Name        string
		Text        string    `json:",omitempty"`
		Deployments []Service `json:",omitempty"`
	}
	var all []read
	for _, region := range regions {
		services := slices.Clone(region.Deployed.Services)
		for i := range services {
			services[i].Repository = "" // the agent knows which one it is
		}
		all = append(all, read{region.Name, region.Facts, services})
	}
	data, err := json.MarshalIndent(all, "  ", "  ")
	if err != nil { // plain strings always encode
		panic(err)
	}
	return len(data)
}

func readDeployments(dir, name string) (Deployments, error) {
	data, err := readBeside(dir, name, maxDeployments)
	if err != nil || name == "" {
		return Deployments{}, err
	}
	var deployed Deployments
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&deployed); err != nil {
		return Deployments{}, fmt.Errorf("%s: %w", name, err)
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return Deployments{}, fmt.Errorf("%s: there is more after the end of the list", name)
	}
	if err := deployed.validate(); err != nil {
		return Deployments{}, fmt.Errorf("%s: %w", name, err)
	}
	return deployed, nil
}

func (d Deployments) validate() error {
	var found problems
	_, err := time.Parse(time.DateOnly, d.Made)
	found.check(err == nil, "made must be a day such as 2026-12-24, not %q", d.Made)
	found.checkServices("services", d.Services)
	for i, service := range d.Services {
		found.check(ValidRepository(service.Repository), "services[%d]: repository must look like owner/name, not %q", i, service.Repository)
	}
	return errors.Join(found...)
}

// checkServices checks entries without their repository. name is what the file
// calls the list.
func (p *problems) checkServices(name string, services []Service) {
	seen := map[string]bool{}
	for i, service := range services {
		p.check(!blank(service.ID), "%s[%d]: id is required", name, i)
		tidy := strings.Join(strings.Fields(service.ID), " ") == service.ID // the agent copies it, and has to hit it
		p.check(blank(service.ID) || tidy && utf8.RuneCountInString(service.ID) <= maxServiceID, "%s[%d]: id must be one line of at most %d characters, without spaces around it", name, i, maxServiceID)
		id := strings.ToLower(service.ID) // an answer may name it in other letters
		p.check(!seen[id], "%s[%d]: %s is listed twice", name, i, service.ID)
		seen[id] = true
		p.check(!blank(service.Environment), "%s[%d]: environment is required", name, i)
	}
}

// checkNames checks the names of regions. name is what the file calls the list.
func (p *problems) checkNames(name string, regions []Region) {
	seen := map[string]bool{}
	for i, region := range regions {
		id := strings.ToLower(region.Name) // north and North would be hard to tell apart
		p.check(regionPattern.MatchString(region.Name), "%s[%d]: name must have only letters, digits, - and _, not %q", name, i, region.Name)
		p.check(!seen[id], "%s[%d]: %s is listed twice", name, i, region.Name)
		seen[id] = true
	}
}

// CheckFrozen checks what an answer file kept of the texts about a repository, its
// organization and its regions. They came from a configuration, so its checks and
// limits hold for what somebody writes there by hand too. A region may have only a
// name, because its file can say nothing about this repository.
func CheckFrozen(notes, organization string, regions []Region) error {
	var found problems
	checkSize := func(name, text string, limit int) {
		found.check(written(text) <= limit, "%s has %d bytes, and the limit is %d", name, written(text), limit)
	}
	checkSize("notes", notes, maxNotes)
	checkSize("organization", organization, maxText)
	found.checkNames("region_notes", regions)
	for i, region := range regions {
		checkSize(fmt.Sprintf("region_notes[%d]: text", i), region.Facts, maxText)
		list := fmt.Sprintf("region_notes[%d]: deployments", i)
		found.checkServices(list, region.Deployed.Services)
		for j, service := range region.Deployed.Services {
			found.check(service.Repository == "", "%s[%d]: leave out repository, because the file is about one, and so is each entry", list, j)
		}
	}
	size := sizeOf(regions)
	found.check(size <= maxRegions, "region_notes: the agent would read %d bytes about them with every question, and the limit is %d", size, maxRegions)
	return errors.Join(found...)
}

// written returns how many bytes a text had in the file that people wrote. JSON
// turns each byte that is no UTF-8 into a character of three.
func written(text string) int { return len(text) - 2*strings.Count(text, "\uFFFD") }

func (c Config) checkRegions(p *problems) {
	p.checkNames("regions", c.Regions)
	for i, region := range c.Regions {
		p.check(region.Notes != "" || region.Deployments != "", "regions[%d]: notes or deployments is required", i)
	}
	for i, repository := range c.Repositories {
		for j, name := range repository.Regions {
			known := slices.ContainsFunc(c.Regions, func(region Region) bool { return region.Name == name })
			p.check(known, "repositories[%d].regions[%d]: %q is not in regions", i, j, name)
			p.check(!slices.Contains(repository.Regions[:j], name), "repositories[%d].regions[%d]: %s is listed twice", i, j, name)
		}
	}
}
