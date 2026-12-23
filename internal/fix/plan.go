// Package fix updates vulnerable dependencies and runtimes with the project's
// own package manager, and checks the result by scanning again.
package fix

import (
	"slices"

	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/scan"
	"github.com/yezz123/mendwire/internal/version"
)

// Plan is the update of one package or runtime everywhere a project uses it.
type Plan struct {
	Kind      model.Kind      `json:"kind"`
	Ecosystem string          `json:"ecosystem"`
	Name      string          `json:"name"`
	Targets   []Target        `json:"targets"`
	Findings  []model.Finding `json:"findings"`
	// Workaround marks a temporary change to the project's own code, for one
	// vulnerability that no update resolves yet. It has no targets.
	Workaround bool `json:"workaround,omitempty"`
}

// Target is one file that declares the component.
type Target struct {
	Path string `json:"path"`
	// To is the lowest version that resolves the findings in this file.
	To string `json:"to"`
	// Places lists the vulnerable declarations in the file.
	Places []model.Component `json:"places"`
}

// To returns the version that resolves every finding of the plan.
func (p Plan) To() string { return scan.RequiredVersion(p.Findings) }

// From lists the vulnerable versions in use.
func (p Plan) From() []string {
	var versions []string
	seen := map[string]bool{}
	for _, finding := range p.Findings {
		if value := finding.Component.Version; !seen[value] {
			seen[value] = true
			versions = append(versions, value)
		}
	}
	return versions
}

// inUse lists the versions that a scan found in some files, lowest first.
func (p Plan) inUse(result scan.Result, files ...string) []string {
	var versions []string
	for _, component := range result.Found {
		if component.Name == p.Name && component.Ecosystem == p.Ecosystem && slices.Contains(files, component.Path) {
			versions = append(versions, component.Version)
		}
	}
	slices.SortFunc(versions, version.Compare)
	return slices.Compact(versions)
}

// CrossesMajor reports whether one of the new versions has a major version that
// was not in use before, so that it may need changes to the code.
func (p Plan) CrossesMajor(installed []string) bool {
	return slices.ContainsFunc(installed, func(value string) bool {
		return !slices.ContainsFunc(p.From(), func(from string) bool { return version.Major(from) == version.Major(value) })
	})
}

// Plans groups findings into updates, keeping their order. Findings without a
// fix are left out, and so are distribution packages, which are updated by
// rebuilding the image.
func Plans(findings []model.Finding) []Plan {
	var order []string
	grouped := map[string][]model.Finding{}
	for _, finding := range findings {
		component := finding.Component
		if finding.FixedVersion == "" || component.Kind == model.KindOS {
			continue
		}
		key := component.Ecosystem + "\x00" + component.Name
		if grouped[key] == nil {
			order = append(order, key)
		}
		grouped[key] = append(grouped[key], finding)
	}
	plans := make([]Plan, 0, len(order))
	for _, key := range order {
		// The same findings always make the same plan, however urgent they are.
		slices.SortStableFunc(grouped[key], model.CompareFindings)
		plans = append(plans, newPlan(grouped[key]))
	}
	return plans
}

func newPlan(findings []model.Finding) Plan {
	component := findings[0].Component
	plan := Plan{Kind: component.Kind, Ecosystem: component.Ecosystem, Name: component.Name, Findings: findings}
	index := map[string]int{}
	byFile := map[string][]model.Finding{}
	for _, finding := range findings {
		place := finding.Component
		position, known := index[place.Path]
		if !known {
			position = len(plan.Targets)
			index[place.Path] = position
			plan.Targets = append(plan.Targets, Target{Path: place.Path})
		}
		target := &plan.Targets[position]
		if !slices.Contains(target.Places, place) {
			target.Places = append(target.Places, place)
		}
		byFile[place.Path] = append(byFile[place.Path], finding)
	}
	for i := range plan.Targets {
		plan.Targets[i].To = scan.RequiredVersion(byFile[plan.Targets[i].Path])
	}
	return plan
}
