package source

import (
	"context"
	"net/http"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/httpx"
	"github.com/yezz123/mendwire/internal/model"
)

// Details returns the full text of an advisory, or "" when OSV has none. After
// a scan the record is usually in the cache already.
func (o *OSV) Details(ctx context.Context, advisory model.Advisory) (string, error) {
	ids := advisory.IDs()
	rank := func(id string) int {
		switch {
		case strings.HasPrefix(id, "GHSA-"):
			return 0 // the most complete texts
		case strings.HasPrefix(id, "CVE-"):
			return 2
		}
		return 1
	}
	slices.SortStableFunc(ids, func(a, b string) int { return rank(a) - rank(b) })
	for _, id := range ids {
		record, err := o.record(ctx, id)
		if httpx.HasStatus(err, http.StatusNotFound) {
			continue
		}
		if err != nil {
			return "", err
		}
		if record.Details != "" {
			return record.Details, nil
		}
	}
	return "", nil
}
