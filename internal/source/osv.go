package source

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/yezz123/mendwire/internal/httpx"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/version"
)

const (
	osvBaseURL     = "https://api.osv.dev"
	osvBatchSize   = 1000 // the API's limit
	osvConcurrency = 32
	osvMaxPages    = 50
)

// OSV queries OSV.dev, which combines GitHub's database with those of language
// communities, Linux distributions and, for runtimes, Bitnami.
type OSV struct {
	http    *httpx.Client
	baseURL string
	cache   cache[osvRecord]
}

// NewOSV returns the source. An empty baseURL means the public service.
func NewOSV(client *httpx.Client, baseURL string) *OSV {
	if baseURL == "" {
		baseURL = osvBaseURL
	}
	return &OSV{http: client, baseURL: baseURL}
}

// Name implements Source.
func (*OSV) Name() string { return "osv" }

type osvPackage struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
}

type osvQuery struct {
	Package   osvPackage `json:"package"`
	Version   string     `json:"version"`
	PageToken string     `json:"page_token,omitempty"`
}

type osvSeverity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

type osvRecord struct {
	ID        string        `json:"id"`
	Summary   string        `json:"summary"`
	Details   string        `json:"details"`
	Aliases   []string      `json:"aliases"`
	Upstream  []string      `json:"upstream"`
	Published time.Time     `json:"published"`
	Withdrawn *time.Time    `json:"withdrawn"`
	Severity  []osvSeverity `json:"severity"`
	Affected  []struct {
		Package  osvPackage    `json:"package"`
		Severity []osvSeverity `json:"severity"`
		Ranges   []struct {
			Type   string `json:"type"`
			Events []struct {
				Introduced   string `json:"introduced"`
				Fixed        string `json:"fixed"`
				LastAffected string `json:"last_affected"`
			} `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
	// DatabaseSpecific differs between databases, so it is decoded on demand.
	DatabaseSpecific json.RawMessage `json:"database_specific"`
}

// osvTarget returns the name OSV files a component under.
func osvTarget(component model.Component) osvPackage {
	switch {
	case component.Kind != model.KindRuntime:
		return osvPackage{component.Ecosystem, component.Name}
	case component.Name == "go":
		return osvPackage{model.EcosystemGo, "stdlib"}
	default:
		return osvPackage{"Bitnami", component.Name}
	}
}

// Find implements Source. It returns what it could read next to an error about
// a record.
func (o *OSV) Find(ctx context.Context, components []model.Component) (Result, error) {
	var queries []osvQuery
	index := map[osvQuery]int{}
	using := map[int][]model.Component{}
	for _, component := range components {
		if component.Floating || component.Version == "" {
			continue
		}
		query := osvQuery{Package: osvTarget(component), Version: component.Version}
		position, seen := index[query]
		if !seen {
			position = len(queries)
			index[query] = position
			queries = append(queries, query)
		}
		using[position] = append(using[position], component)
	}

	found, err := o.query(ctx, queries)
	if err != nil {
		return Result{}, err
	}
	var ids []string
	for _, matched := range found {
		ids = append(ids, matched...)
	}
	slices.Sort(ids)
	records, err := o.records(ctx, slices.Compact(ids))

	var result Result
	for position, matched := range found {
		for _, id := range matched {
			record, read := records[id]
			if !read || record.Withdrawn != nil {
				continue
			}
			fixed := record.fix(queries[position])
			for _, advisory := range record.advisories() {
				for _, component := range using[position] {
					result.Matches = append(result.Matches, Match{Component: component, Advisory: advisory, Fixed: fixed})
				}
			}
		}
	}
	return result, err
}

// query returns the advisory IDs for each query, following pagination.
func (o *OSV) query(ctx context.Context, queries []osvQuery) ([][]string, error) {
	found := make([][]string, len(queries))
	pending := make([]int, len(queries))
	for i := range pending {
		pending[i] = i
	}
	queries = slices.Clone(queries)

	for page := 0; len(pending) > 0; page++ {
		if page == osvMaxPages {
			return nil, fmt.Errorf("query returned more than %d pages", osvMaxPages)
		}
		chunks := slices.Collect(slices.Chunk(pending, osvBatchSize))
		next := make([][]int, len(chunks))
		group, groupContext := errgroup.WithContext(ctx)
		group.SetLimit(4)
		for number, chunk := range chunks {
			group.Go(func() error {
				body := struct {
					Queries []osvQuery `json:"queries"`
				}{make([]osvQuery, len(chunk))}
				for i, position := range chunk {
					body.Queries[i] = queries[position]
				}
				var response struct {
					Results []struct {
						Vulns []struct {
							ID string `json:"id"`
						} `json:"vulns"`
						NextPageToken string `json:"next_page_token"`
					} `json:"results"`
				}
				_, err := o.http.JSON(groupContext, httpx.Request{
					Method: http.MethodPost, URL: o.baseURL + "/v1/querybatch", Body: body, Repeatable: true,
				}, &response)
				if err != nil {
					return err
				}
				if len(response.Results) != len(chunk) {
					return fmt.Errorf("asked about %d packages but got %d answers", len(chunk), len(response.Results))
				}
				for i, answer := range response.Results { // chunks never share a position
					position := chunk[i]
					for _, vulnerability := range answer.Vulns {
						found[position] = append(found[position], vulnerability.ID)
					}
					if answer.NextPageToken != "" {
						queries[position].PageToken = answer.NextPageToken
						next[number] = append(next[number], position)
					}
				}
				return nil
			})
		}
		if err := group.Wait(); err != nil {
			return nil, err
		}
		pending = slices.Concat(next...)
	}
	return found, nil
}

// records fetches advisories by ID. One that OSV names but does not have is an
// error that leaves the others alone. Any other failure stops the rest, so that
// an outage ends soon.
func (o *OSV) records(ctx context.Context, ids []string) (map[string]osvRecord, error) {
	records := make(map[string]osvRecord, len(ids))
	missing := make([]error, len(ids))
	var mu sync.Mutex
	group, groupContext := errgroup.WithContext(ctx)
	group.SetLimit(osvConcurrency)
	for i, id := range ids {
		group.Go(func() error {
			record, err := o.record(groupContext, id)
			if httpx.HasStatus(err, http.StatusNotFound) {
				missing[i] = err
				return nil
			}
			if err != nil {
				return err
			}
			rated, err := o.rated(groupContext, record)
			mu.Lock()
			defer mu.Unlock()
			records[id] = rated
			return err
		})
	}
	if err := group.Wait(); err != nil {
		return records, err
	}
	return records, cmp.Or(missing...)
}

// rated fills in a missing severity from an alias, because the Go and
// distribution databases do not rate their entries. An unrated record counts
// too, so it is returned next to an error.
func (o *OSV) rated(ctx context.Context, record osvRecord) (osvRecord, error) {
	if record.severity() != model.SeverityUnknown || record.isBulletin() {
		return record, nil
	}
	for _, alias := range ratedAliases(record) {
		other, err := o.record(ctx, alias)
		if httpx.HasStatus(err, http.StatusNotFound) {
			continue
		}
		if err != nil {
			return record, err
		}
		if severity := other.severity(); severity != model.SeverityUnknown {
			record.Severity = []osvSeverity{{Type: "named", Score: severity.String()}}
			break
		}
	}
	return record, nil
}

// ratedAliases lists aliases likely to carry a severity, best first.
func ratedAliases(record osvRecord) []string {
	var aliases []string
	for _, prefix := range []string{"GHSA-", "BIT-", "CVE-"} {
		for _, id := range slices.Concat(record.Aliases, record.Upstream) {
			if strings.HasPrefix(id, prefix) {
				aliases = append(aliases, id)
				break
			}
		}
	}
	return aliases
}

func (o *OSV) record(ctx context.Context, id string) (osvRecord, error) {
	return o.cache.get(ctx, id, func() (record osvRecord, err error) {
		_, err = o.http.JSON(ctx, httpx.Request{URL: o.baseURL + "/v1/vulns/" + url.PathEscape(id)}, &record)
		return record, err
	})
}

// advisories describes the record. A distribution bulletin such as a Debian
// DSA covers several CVEs, and becomes one advisory for each of them so that
// unrelated vulnerabilities are never merged into one.
func (r osvRecord) advisories() []model.Advisory {
	advisory := r.advisory()
	if !r.isBulletin() {
		return []model.Advisory{advisory}
	}
	var split []model.Advisory
	for _, id := range r.Upstream {
		if strings.HasPrefix(id, "CVE-") { // each is also listed as DEBIAN-CVE-…
			single := advisory
			single.ID, single.Aliases = id, nil
			split = append(split, single)
		}
	}
	return split
}

// isBulletin reports whether the record covers more than one CVE.
func (r osvRecord) isBulletin() bool {
	count := 0
	for _, id := range r.Upstream {
		if strings.HasPrefix(id, "CVE-") {
			count++
		}
	}
	return count > 1
}

func (r osvRecord) advisory() model.Advisory {
	summary := r.Summary
	if summary == "" {
		summary = firstSentence(r.Details)
	}
	return model.Advisory{
		ID:        r.ID,
		Aliases:   slices.Concat(r.Aliases, r.Upstream),
		Summary:   summary,
		URL:       "https://osv.dev/vulnerability/" + url.PathEscape(r.ID),
		Severity:  r.severity(),
		Published: r.Published,
		Sources:   []string{"osv"},
	}
}

// severity reads the rating from wherever the originating database put it.
func (r osvRecord) severity() model.Severity {
	var specific struct {
		Severity any `json:"severity"`
	}
	if json.Unmarshal(r.DatabaseSpecific, &specific) == nil {
		if name, ok := specific.Severity.(string); ok {
			if severity, err := model.ParseSeverity(name); err == nil && severity != model.SeverityUnknown {
				return severity
			}
		}
	}
	ratings := r.Severity
	for _, affected := range r.Affected {
		ratings = slices.Concat(ratings, affected.Severity)
	}
	highest := model.SeverityUnknown
	for _, rating := range ratings {
		if score, ok := model.ScoreCVSS3(rating.Score); ok {
			highest = max(highest, model.SeverityFromScore(score))
		} else if named, err := model.ParseSeverity(rating.Score); err == nil {
			highest = max(highest, named) // Ubuntu rates by name
		}
	}
	return highest
}

// fix returns the version that ends the affected range the query falls in.
func (r osvRecord) fix(query osvQuery) string {
	var fixes []string
	for _, affected := range r.Affected {
		if affected.Package.Ecosystem != query.Package.Ecosystem || !sameName(query.Package.Ecosystem, affected.Package.Name, query.Package.Name) {
			continue
		}
		for _, span := range affected.Ranges {
			if span.Type == "GIT" {
				continue
			}
			introduced := ""
			for _, event := range span.Events {
				switch {
				case event.Introduced != "":
					introduced = event.Introduced
				case event.Fixed != "":
					if (version.Range{Introduced: introduced, Fixed: event.Fixed}).Contains(query.Version) {
						return event.Fixed
					}
					fixes = append(fixes, event.Fixed)
				}
			}
		}
	}
	return version.NearestFix(query.Version, fixes)
}

func sameName(ecosystem, a, b string) bool {
	return strings.EqualFold(model.PackageName(ecosystem, a), model.PackageName(ecosystem, b))
}

// firstSentence shortens a description to something that fits one line.
func firstSentence(text string) string {
	text = strings.Join(strings.Fields(text), " ")
	if sentence, _, found := strings.Cut(text, ". "); found {
		text = sentence
	}
	const limit = 160
	if runes := []rune(text); len(runes) > limit {
		return string(runes[:limit]) + "…"
	}
	return text
}
