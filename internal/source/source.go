// Package source finds advisories that affect a set of components.
package source

import (
	"context"

	"github.com/yezz123/mendwire/internal/model"
)

// Source is one advisory feed.
type Source interface {
	Name() string
	// Find returns the advisories that affect the components. An error means
	// the answer is incomplete, never that nothing was found.
	Find(ctx context.Context, components []model.Component) (Result, error)
}

// Result is what one source knows about the components.
type Result struct {
	Matches []Match
	Notices []model.Notice
	// Briefings links CVE IDs to Zero Wire briefings about them.
	Briefings map[string]string
}

// Match says that one source considers a component affected.
type Match struct {
	Component model.Component
	Advisory  model.Advisory
	Fixed     string
	// Report marks a match read from another tool's report. When a feed
	// reports the same vulnerability, the report only adds its name.
	Report bool
}

// Enricher adds what another feed knows to findings after they are merged.
type Enricher interface {
	Name() string
	// Enrich changes the findings in place. An error means that some findings
	// may lack what the feed would have added, never that it has nothing.
	Enrich(ctx context.Context, findings []model.Finding) error
}

// Reporter runs another tool on a project and returns what it reported.
type Reporter interface {
	Name() string
	// Report checks the project in dir. An error means that the tool did not
	// finish, never that it found nothing.
	Report(ctx context.Context, dir string) (Source, error)
}

// Inspector runs another tool that looks for something other than vulnerable
// versions, such as secrets in the code.
type Inspector interface {
	Name() string
	// Inspect checks the project in dir. An error means that the tool did not
	// finish, never that it found nothing.
	Inspect(ctx context.Context, dir string) (Inspection, error)
}

// Inspection is what an Inspector found. Paths are relative to the project.
type Inspection struct {
	Secrets   []model.Secret
	Workflows []model.Workflow
}
