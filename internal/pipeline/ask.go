package pipeline

import (
	"context"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/parallel"
	"github.com/yezz123/mendwire/internal/plan"
)

// Project is one that somebody has scanned already.
type Project struct {
	Repository config.Repository
	Dir        string
	Findings   []model.Finding
}

// Ask asks about the vulnerabilities of projects that are scanned already, in the
// order in which Run would do that. The eval compares the order of a plan with the
// usual one this way. It changes nothing, and leaves the checkouts where they are.
func (p *Pipeline) Ask(ctx context.Context, projects []Project) ([]bundle.Repository, *plan.Record) {
	visits := make([]*visit, len(projects))
	for i, project := range projects {
		visits[i] = &visit{pipeline: p, repository: project.Repository, dir: project.Dir, scanned: true}
		visits[i].found.Name, visits[i].found.Scan.Findings = project.Repository.Name, project.Findings
	}
	var record *plan.Record
	if p.Planner != nil {
		record = p.planned(ctx, visits, func(int, bool) {})
	} else {
		_ = parallel.Run(ctx, len(visits), p.Config.Limits.Parallel, func(ctx context.Context, i int) error {
			_ = visits[i].do(func() error { return visits[i].all(ctx) })
			return nil // a question that failed has no answer
		})
	}
	found := make([]bundle.Repository, len(visits))
	for i, visit := range visits {
		found[i] = visit.found
	}
	return found, record
}
