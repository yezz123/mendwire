package eval

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/grade"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/triage"
)

// gap says why nobody can be asked about a question.
type gap struct {
	reason grade.Reason
	why    string // for the log; it names the package
}

// findingsFor builds the findings that triage asks about. For each question,
// every component with its ecosystem, its package and one of its versions
// gets the frozen advisory and fixed version. They all take the question's
// spelling of the package, so that triage asks one question about it however
// the files write the name. As in a run, a place that only development tools use
// does not count, unless attackers use the vulnerability. gaps has the questions
// that are left without a finding.
func findingsFor(questions []grade.Question, components []model.Component) (found []model.Finding, gaps map[string]gap) {
	gaps = map[string]gap{}
	for _, q := range questions {
		before, inTools := len(found), false
		for _, component := range components {
			if component.Ecosystem != q.Ecosystem || !model.SameName(component.Name, q.Package) || !slices.Contains(q.Versions, component.Version) {
				continue
			}
			component.Name = q.Package
			finding := model.Finding{Component: component, Advisory: q.Advisory, FixedVersion: q.FixedVersion}
			if triage.OnlyInTools(finding) {
				inTools = true
				continue
			}
			found = append(found, finding)
		}
		name := fmt.Sprintf("%s package %s at %s", q.Ecosystem, q.Package, strings.Join(q.Versions, " or "))
		switch {
		case len(found) > before:
		case inTools:
			gaps[q.ID] = gap{grade.ReasonDevelopmentOnly, "only development tools use the " + name}
		default:
			gaps[q.ID] = gap{grade.ReasonPackageMissing, "the project has no " + name}
		}
	}
	return found, gaps
}

// frozen returns the details of each advisory as its question froze them, in
// place of today's feeds. An advisory that two questions share keeps the text
// of the first.
func frozen(questions []grade.Question) func(context.Context, model.Advisory) (string, error) {
	details := map[string]string{}
	for _, q := range questions {
		if _, known := details[q.Advisory.ID]; !known {
			details[q.Advisory.ID] = q.Details
		}
	}
	return func(_ context.Context, advisory model.Advisory) (string, error) {
		return details[advisory.ID], nil
	}
}
