package fix

import (
	"cmp"
	"slices"
	"strings"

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
	// To is the lowest version that resolves every finding in this file.
	To string `json:"to"`
}

// To returns the version that resolves every finding of the plan.
func (p Plan) To() string { return scan.RequiredVersion(p.Findings) }

// From lists the vulnerable versions in use, lowest first.
func (p Plan) From() []string {
	var versions []string
	for _, finding := range p.Findings {
		versions = append(versions, finding.Component.Version)
	}
	return inOrder(versions)
}

// Step is what some of the versions in use have to become.
type Step struct {
	From []string
	To   string
}

// Steps lists the lowest version that fixes each version in use. Two release
// lines of a runtime, for example, have a fix each.
func (p Plan) Steps() []Step {
	found := map[string][]model.Finding{}
	for _, finding := range p.Findings {
		found[finding.Component.Version] = append(found[finding.Component.Version], finding)
	}
	var steps []Step
	places := map[string]int{}
	for _, from := range p.From() {
		to := scan.RequiredVersion(found[from])
		place, known := places[to]
		if !known {
			place = len(steps)
			places[to] = place
			steps = append(steps, Step{To: to})
		}
		steps[place].From = append(steps[place].From, from)
	}
	return steps
}

// Wanted lists the versions that the steps lead to.
func (p Plan) Wanted() []string {
	var versions []string
	for _, step := range p.Steps() {
		versions = append(versions, step.To)
	}
	return versions
}

// isAbout reports whether the plan updates this package, in one file or another.
func (p Plan) isAbout(component model.Component) bool {
	return component.Name == p.Name && component.Ecosystem == p.Ecosystem
}

// inUse lists the versions that a scan found in each file.
func (p Plan) inUse(result scan.Result) map[string][]string {
	files := map[string][]string{}
	for _, component := range result.Found {
		if p.isAbout(component) {
			files[component.Path] = append(files[component.Path], component.Version)
		}
	}
	return files
}

// inOrder sorts versions, lowest first, and leaves out the second of two that are
// written the same.
func inOrder(versions []string) []string {
	slices.SortFunc(versions, func(a, b string) int { return cmp.Or(version.Compare(a, b), strings.Compare(a, b)) })
	return slices.Compact(versions)
}

// CrossesMajor reports whether one of the new versions has a major version that
// was not in use before, so that it may need changes to the code.
func (p Plan) CrossesMajor(installed []string) bool {
	return slices.ContainsFunc(installed, func(value string) bool {
		return !slices.ContainsFunc(p.From(), func(from string) bool { return version.Major(from) == version.Major(value) })
	})
}

// Plans groups findings into updates, keeping their order. Findings without an
// update are left out, and so are distribution packages, which are updated by
// rebuilding the image.
func Plans(findings []model.Finding) []Plan {
	var order []string
	grouped := map[string][]model.Finding{}
	for _, finding := range findings {
		component := finding.Component
		if !scan.HasUpdate(finding) || component.Kind == model.KindOS {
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
	byFile := map[string][]model.Finding{}
	for _, finding := range findings {
		file := finding.Component.Path
		if byFile[file] == nil {
			plan.Targets = append(plan.Targets, Target{Path: file})
		}
		byFile[file] = append(byFile[file], finding)
	}
	for i := range plan.Targets {
		plan.Targets[i].To = scan.RequiredVersion(byFile[plan.Targets[i].Path])
	}
	return plan
}
