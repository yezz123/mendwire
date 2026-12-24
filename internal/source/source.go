// Package source finds advisories that affect a set of components.
package source

import (
	"cmp"
	"context"
	"net/http"

	"golang.org/x/sync/errgroup"

	"github.com/yezz123/mendwire/internal/httpx"
	"github.com/yezz123/mendwire/internal/model"
)

// Source is one advisory feed. The agent gets the texts of its advisories only
// when it also has a method Details, as OSV does.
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

// add appends the matches and notices of another answer.
func (r *Result) add(other Result) {
	r.Matches = append(r.Matches, other.Matches...)
	r.Notices = append(r.Notices, other.Notices...)
}

// each asks the questions with the numbers 0 to n-1, some at the same time. An
// answer that does not exist is an error, but leaves the other questions alone.
// Any other failure stops them, so that an outage ends soon.
func each(ctx context.Context, n, limit int, ask func(ctx context.Context, i int) error) error {
	missing := make([]error, n)
	group, groupContext := errgroup.WithContext(ctx)
	group.SetLimit(limit)
	for i := range n {
		group.Go(func() error {
			err := ask(groupContext, i)
			if httpx.HasStatus(err, http.StatusNotFound) {
				missing[i] = err
				return nil
			}
			return err
		})
	}
	if err := group.Wait(); err != nil {
		return err
	}
	return cmp.Or(missing...) // the first by number, so that every run names the same
}

// Match says that one source considers a component affected.
type Match struct {
	Component model.Component
	Advisory  model.Advisory
	Fixed     string
	// Report marks a match read from another tool's report. When a feed
	// reports the same vulnerability, the report only adds its name. The scan
	// sets it.
	Report bool
}

// Enricher adds what another feed knows to findings after they are merged.
type Enricher interface {
	Name() string
	// Decides reports whether what the feed adds can change whether a check
	// passes. A check that could not read such a feed is incomplete.
	Decides() bool
	// Enrich changes the findings in place. An error means that some findings
	// may lack what the feed would have added, never that it has nothing.
	Enrich(ctx context.Context, findings []model.Finding) error
}
