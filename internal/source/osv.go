package source

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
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
				Introduced string `json:"introduced"`
				Fixed      string `json:"fixed"`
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

// osvQueries returns one query for each package in each version, and the
// components that it is about.
func osvQueries(components []model.Component) ([]osvQuery, map[osvQuery][]model.Component) {
	var queries []osvQuery
	using := map[osvQuery][]model.Component{}
	for _, component := range components {
		if component.Floating || component.Version == "" {
			continue
		}
		query := osvQuery{Package: osvTarget(component), Version: component.Version}
		if using[query] == nil {
			queries = append(queries, query)
		}
		using[query] = append(using[query], component)
	}
	return queries, using
}

// Find implements Source. It returns what it could read next to an error about
// a record.
func (o *OSV) Find(ctx context.Context, components []model.Component) (Result, error) {
	queries, using := osvQueries(components)
	found, err := o.query(ctx, queries)
	if err != nil {
		return Result{}, err
	}
	ids := slices.Concat(slices.Collect(maps.Values(found))...)
	slices.Sort(ids)
	records, err := o.records(ctx, slices.Compact(ids))

	var result Result
	for _, query := range queries {
		for _, id := range found[query] {
			record, read := records[id]
			if !read || record.Withdrawn != nil {
				continue
			}
			fixed := record.fix(using[query][0]) // the others have the same name and version
			for _, advisory := range record.advisories() {
				for _, component := range using[query] {
					result.Matches = append(result.Matches, Match{Component: component, Advisory: advisory, Fixed: fixed})
				}
			}
		}
	}
	return result, err
}

// query returns the advisory IDs for each query. An answer can have more pages,
// so it asks again about the queries that are not finished.
func (o *OSV) query(ctx context.Context, queries []osvQuery) (map[osvQuery][]string, error) {
	found := make(map[osvQuery][]string, len(queries))
	for range osvMaxPages {
		answers, err := o.ask(ctx, queries)
		if err != nil {
			return nil, err
		}
		var unfinished []osvQuery
		for i, answer := range answers {
			query := queries[i]
			query.PageToken = "" // as the caller knows it
			for _, vulnerability := range answer.Vulns {
				found[query] = append(found[query], vulnerability.ID)
			}
			if answer.NextPageToken != "" {
				query.PageToken = answer.NextPageToken
				unfinished = append(unfinished, query)
			}
		}
		if len(unfinished) == 0 {
			return found, nil
		}
		queries = unfinished
	}
	return nil, fmt.Errorf("query returned more than %d pages", osvMaxPages)
}

type osvAnswer struct {
	Vulns []struct {
		ID string `json:"id"`
	} `json:"vulns"`
	NextPageToken string `json:"next_page_token"`
}

// ask returns one answer for each query. It sends them in batches, some at the
// same time.
func (o *OSV) ask(ctx context.Context, queries []osvQuery) ([]osvAnswer, error) {
	batches := slices.Collect(slices.Chunk(queries, osvBatchSize))
	answers := make([][]osvAnswer, len(batches))
	group, groupContext := errgroup.WithContext(ctx)
	group.SetLimit(4)
	for i, batch := range batches {
		group.Go(func() (err error) {
			answers[i], err = o.askBatch(groupContext, batch)
			return err
		})
	}
	err := group.Wait()
	return slices.Concat(answers...), err
}

func (o *OSV) askBatch(ctx context.Context, queries []osvQuery) ([]osvAnswer, error) {
	var response struct {
		Results []osvAnswer `json:"results"`
	}
	_, err := o.http.JSON(ctx, httpx.Request{
		Method: http.MethodPost, URL: o.baseURL + "/v1/querybatch", Repeatable: true,
		Body: map[string][]osvQuery{"queries": queries},
	}, &response)
	if err == nil && len(response.Results) != len(queries) {
		err = fmt.Errorf("asked about %d packages but got %d answers", len(queries), len(response.Results))
	}
	return response.Results, err
}

// records fetches advisories by ID. It returns those it could read next to an
// error about another one.
func (o *OSV) records(ctx context.Context, ids []string) (map[string]osvRecord, error) {
	records := make(map[string]osvRecord, len(ids))
	var mu sync.Mutex
	err := each(ctx, len(ids), osvConcurrency, func(ctx context.Context, i int) error {
		record, err := o.record(ctx, ids[i])
		if err != nil {
			return err
		}
		rated, err := o.rated(ctx, record)
		mu.Lock()
		defer mu.Unlock()
		records[ids[i]] = rated
		return err
	})
	return records, err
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

// fix returns the version that ends the affected range the component falls in.
func (r osvRecord) fix(component model.Component) string {
	target, compare := osvTarget(component), version.Order(component.Kind)
	var fixes []string
	for _, affected := range r.Affected {
		if affected.Package.Ecosystem != target.Ecosystem || !sameName(target.Ecosystem, affected.Package.Name, target.Name) {
			continue
		}
		for _, span := range affected.Ranges {
			if span.Type == "GIT" {
				continue
			}
			started := false
			for _, event := range span.Events {
				switch {
				case event.Introduced != "":
					started = event.Introduced == "0" || compare(component.Version, event.Introduced) >= 0
				case event.Fixed != "":
					if started && compare(component.Version, event.Fixed) < 0 {
						return event.Fixed
					}
					fixes = append(fixes, event.Fixed)
				}
			}
		}
	}
	return version.NearestFix(component.Kind, component.Version, fixes)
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
