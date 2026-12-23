package triage

import (
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/model"
)

// onlySummary marks the basis of an answer that had to do without the full text
// of the advisory, because it could not be loaded.
const onlySummary = "-summary"

// topic is one vulnerability in one package, wherever the project declares it.
type topic struct {
	finding  model.Finding
	versions []string
	uses     []Use
	details  string
	short    bool // whether the full text of the advisory could not be loaded
	basis    string
	answer   *Answer
}

func (t *topic) key(repository string) string {
	return strings.Join([]string{repository, t.finding.Component.Ecosystem, t.finding.Component.Name, t.finding.Advisory.ID}, " ")
}

// text is everything the advisory says.
func (t *topic) text() string { return t.finding.Advisory.Summary + "\n" + t.details }

func (t *topic) files() []string {
	files := make([]string, len(t.uses))
	for i, use := range t.uses {
		files[i] = use.File
	}
	return files
}

// topicsOf groups the findings by package and vulnerability, most urgent first.
func topicsOf(request Request) []*topic {
	findings := slices.Clone(request.Findings)
	Sort(findings, nil)
	var topics []*topic
	index := map[string]*topic{}
	for _, finding := range findings {
		component := finding.Component
		if OnlyInTools(finding) && !request.Asked {
			continue
		}
		item := &topic{finding: finding}
		if known := index[item.key("")]; known != nil {
			item = known
		} else {
			index[item.key("")] = item
			topics = append(topics, item)
		}
		if !slices.Contains(item.versions, component.Version) {
			item.versions = append(item.versions, component.Version)
			slices.Sort(item.versions)
		}
		item.uses = append(item.uses, Use{component.Version, component.Path, component.Scope})
	}
	return topics
}
