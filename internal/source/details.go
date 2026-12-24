package source

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/httpx"
	"github.com/yezz123/mendwire/internal/model"
)

// maxVendorDetails bounds a text that a repository's maintainers wrote. It is
// well above what triage passes on.
const maxVendorDetails = 20000

// Details returns a lookup that asks every source with advisory texts, in the
// given order, and returns the first text. It is nil when no source has texts.
// A source that fails is skipped. Its error comes back too, also next to the text
// of another source, because that text may say less.
func Details(sources []Source) func(context.Context, model.Advisory) (string, error) {
	type describer interface {
		Details(context.Context, model.Advisory) (string, error)
	}
	var feeds []describer
	for _, feed := range sources {
		if feed, ok := feed.(describer); ok {
			feeds = append(feeds, feed)
		}
	}
	if len(feeds) == 0 {
		return nil
	}
	return func(ctx context.Context, advisory model.Advisory) (string, error) {
		var failure error
		for _, feed := range feeds {
			details, err := feed.Details(ctx, advisory)
			if details != "" {
				return details, failure
			}
			if failure == nil {
				failure = err
			}
		}
		return "", failure
	}
}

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

// Details returns the text a watched repository published with an advisory, or
// "" when the advisory is not from one. OSV imports these texts days later, so
// until then this is the only full text. After a scan the repository's list is
// in the cache already.
func (v *Vendor) Details(ctx context.Context, advisory model.Advisory) (string, error) {
	repository := v.publisher(advisory.URL)
	if repository == "" {
		return "", nil
	}
	advisories, err := v.cache.get(ctx, repository, func() ([]github.SecurityAdvisory, error) {
		return v.github.SecurityAdvisories(ctx, repository)
	})
	if err != nil {
		return "", err
	}
	ids := advisory.IDs()
	for _, published := range advisories {
		if slices.Contains(ids, published.GHSA) {
			if runes := []rune(published.Description); len(runes) > maxVendorDetails {
				return string(runes[:maxVendorDetails]), nil
			}
			return published.Description, nil
		}
	}
	return "", nil
}

// publisher returns the watched repository that an advisory's link points into,
// or "". Links come from reports too, so only watched repositories are asked.
func (v *Vendor) publisher(link string) string {
	address, err := url.Parse(link)
	if err != nil {
		return ""
	}
	parts := strings.Split(strings.Trim(address.Path, "/"), "/")
	if len(parts) != 5 || parts[2] != "security" || parts[3] != "advisories" {
		return ""
	}
	for _, watch := range v.watch {
		if strings.EqualFold(watch.Repository, parts[0]+"/"+parts[1]) {
			return watch.Repository
		}
	}
	return ""
}
