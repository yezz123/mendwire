package source

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/httpx"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/version"
)

const zeroWireFeedURL = "https://radar.cloudflare.com/zero-wire/feed?format=json"

// zeroWireRuntime says how Zero Wire and CVE records refer to a runtime.
type zeroWireRuntime struct {
	label    string
	tags     []string // lower case
	products []string // product names in CVE records, lower case
}

var zeroWireRuntimes = map[string]zeroWireRuntime{
	"node":       {"Node.js", []string{"node.js"}, []string{"node", "nodejs", "node.js"}},
	"php":        {"PHP", []string{"php"}, []string{"php"}},
	"ruby":       {"Ruby", []string{"ruby"}, []string{"ruby"}},
	"python":     {"Python", []string{"python", "cpython"}, []string{"python", "cpython"}},
	"go":         {"Go", []string{"go", "golang"}, []string{"go"}},
	"java":       {"Java", []string{"java", "openjdk"}, []string{"openjdk", "oracle java se", "java se"}},
	"nginx":      {"nginx", []string{"nginx"}, []string{"nginx", "nginx open source"}},
	"apache":     {"Apache HTTP Server", []string{"apache", "apache http server", "httpd"}, []string{"apache http server"}},
	"haproxy":    {"HAProxy", []string{"haproxy"}, []string{"haproxy", "haproxy community edition"}},
	"wordpress":  {"WordPress", []string{"wordpress"}, []string{"wordpress", "wordpress-develop"}},
	"postgresql": {"PostgreSQL", []string{"postgresql", "postgres"}, []string{"postgresql"}},
	"mariadb":    {"MariaDB", []string{"mariadb"}, []string{"mariadb", "mariadb server"}},
	"mongodb":    {"MongoDB", []string{"mongodb"}, []string{"mongodb server", "mongodb"}},
	"redis":      {"Redis", []string{"redis"}, []string{"redis"}},
	"valkey":     {"Valkey", []string{"valkey"}, []string{"valkey"}},
	"memcached":  {"Memcached", []string{"memcached"}, []string{"memcached"}},
	"rabbitmq":   {"RabbitMQ", []string{"rabbitmq"}, []string{"rabbitmq", "rabbitmq-server"}},
	"grafana":    {"Grafana", []string{"grafana"}, []string{"grafana", "grafana oss"}},
}

// titlePatterns finds a runtime in a title, by its label.
var titlePatterns = func() map[string]*regexp.Regexp {
	patterns := map[string]*regexp.Regexp{}
	for _, runtime := range zeroWireRuntimes {
		spelling := "(?i)"
		if runtime.label == "Go" {
			spelling = "" // "go" is also a verb
		}
		patterns[runtime.label] = regexp.MustCompile(spelling + `(^|[^\w.])` + regexp.QuoteMeta(runtime.label) + `($|[^\w.])`)
	}
	return patterns
}()

// ZeroWire reads Cloudflare's feed of urgent threats. The feed has no version
// ranges, so for each threat that concerns a runtime in use the source reads
// the vendor's CVE record. That works on the day a CVE is published, before
// the shared databases have processed it.
type ZeroWire struct {
	http    *httpx.Client
	feedURL string
	cveURL  string

	feed    cache[[]zeroWireItem]
	records cache[cveRecord]
}

// NewZeroWire returns the source. Empty URLs mean the public services.
func NewZeroWire(client *httpx.Client, feedURL, cveURL string) *ZeroWire {
	if feedURL == "" {
		feedURL = zeroWireFeedURL
	}
	if cveURL == "" {
		cveURL = cveBaseURL
	}
	return &ZeroWire{http: client, feedURL: feedURL, cveURL: cveURL}
}

// Name implements Source.
func (*ZeroWire) Name() string { return "zero-wire" }

type zeroWireItem struct {
	URL     string   `json:"url"`
	Title   string   `json:"title"`
	Tags    []string `json:"tags"`
	Details struct {
		CVEs []string `json:"cves"`
	} `json:"_zero_wire"`
}

// concerns reports whether the item is about the runtime. Tags are broad: a
// WordPress flaw is also tagged PHP.
func (i zeroWireItem) concerns(runtime zeroWireRuntime) bool {
	return slices.ContainsFunc(i.Tags, func(tag string) bool {
		return slices.Contains(runtime.tags, strings.ToLower(tag))
	})
}

// names reports whether the title mentions the runtime by name.
func (i zeroWireItem) names(runtime zeroWireRuntime) bool {
	return titlePatterns[runtime.label].MatchString(i.Title)
}

// aboutAnother reports whether the title names a different runtime and not this
// one, as with a WordPress flaw that is also tagged PHP.
func (i zeroWireItem) aboutAnother(runtime zeroWireRuntime) bool {
	if i.names(runtime) {
		return false
	}
	for _, other := range zeroWireRuntimes {
		if other.label != runtime.label && i.names(other) {
			return true
		}
	}
	return false
}

// zeroWireThreat is an item of the feed that concerns a runtime in use.
type zeroWireThreat struct {
	item       zeroWireItem
	runtime    zeroWireRuntime
	components []model.Component
}

// zeroWireThreats returns the threats to the components, in the order of the
// feed.
func zeroWireThreats(items []zeroWireItem, components []model.Component) []zeroWireThreat {
	using := map[string][]model.Component{}
	for _, component := range components {
		if component.Kind == model.KindRuntime {
			using[component.Name] = append(using[component.Name], component)
		}
	}
	var threats []zeroWireThreat
	for _, item := range items {
		for _, name := range slices.Sorted(maps.Keys(using)) {
			if runtime, known := zeroWireRuntimes[name]; known && item.concerns(runtime) {
				threats = append(threats, zeroWireThreat{item, runtime, using[name]})
			}
		}
	}
	return threats
}

// Find implements Source.
func (z *ZeroWire) Find(ctx context.Context, components []model.Component) (Result, error) {
	items, err := z.items(ctx)
	if err != nil {
		return Result{}, err
	}
	result := Result{Briefings: map[string]string{}}
	for _, item := range items {
		for _, id := range item.Details.CVEs {
			result.Briefings[id] = item.URL
		}
	}
	threats := zeroWireThreats(items, components)
	answers := make([]Result, len(threats)) // in the order of the feed, whichever comes first
	err = each(ctx, len(threats), 8, func(ctx context.Context, i int) (err error) {
		answers[i], err = z.examine(ctx, threats[i])
		return err
	})
	for _, answer := range answers {
		result.add(answer)
	}
	return result, err
}

func (z *ZeroWire) items(ctx context.Context) ([]zeroWireItem, error) {
	return z.feed.get(ctx, "", func() ([]zeroWireItem, error) {
		var feed struct {
			Items []zeroWireItem `json:"items"`
		}
		_, err := z.http.JSON(ctx, httpx.Request{URL: z.feedURL}, &feed)
		if err == nil && len(feed.Items) == 0 {
			err = fmt.Errorf("%s returned no items; its format may have changed", z.feedURL)
		}
		return feed.Items, err
	})
}

// zeroWireFlaw is what one CVE record says about a runtime.
type zeroWireFlaw struct {
	advisory model.Advisory
	affected version.Ranges
	unclear  version.Ranges // the record leaves the question open for them
}

// examine compares the components with the CVE records of one threat. A record
// that does not exist yet is an error, and the others still count.
func (z *ZeroWire) examine(ctx context.Context, threat zeroWireThreat) (Result, error) {
	var flaws []zeroWireFlaw
	var missing error
	for _, id := range threat.item.Details.CVEs {
		record, err := z.records.get(ctx, id, func() (cveRecord, error) { return fetchCVE(ctx, z.http, z.cveURL, id) })
		if httpx.HasStatus(err, http.StatusNotFound) {
			missing = err
			continue
		}
		if err != nil {
			return Result{}, err
		}
		if !strings.EqualFold(record.Metadata.State, "PUBLISHED") {
			continue
		}
		affected, unclear, named := record.versions(threat.runtime.products)
		if !named {
			continue // about another product, such as a bundled library
		}
		flaws = append(flaws, zeroWireFlaw{record.advisory(threat.item), affected, unclear})
	}
	var result Result
	for _, component := range threat.components {
		result.add(threat.judge(component, flaws))
	}
	return result, missing
}

// judge says what the flaws mean for one component.
func (t zeroWireThreat) judge(component model.Component, flaws []zeroWireFlaw) Result {
	var result Result
	var fixes []string // on the release line of a moving tag
	byHand := len(flaws) == 0 && t.suspected()
	for _, flaw := range flaws {
		if component.Floating {
			line, affected := flaw.affected.Line(component.Version)
			_, unclear := flaw.unclear.Line(component.Version)
			fixes = append(fixes, line...)
			byHand = byHand || len(line) == 0 && (affected || unclear)
			continue
		}
		span, affected := flaw.affected.Affected(component.Version)
		unclear := slices.ContainsFunc(flaw.unclear, func(span version.Range) bool { return span.Contains(component.Version) })
		if affected {
			fixed := version.NearestFix(component, span.Fixes())
			result.Matches = append(result.Matches, Match{Component: component, Advisory: flaw.advisory, Fixed: fixed})
		}
		byHand = byHand || !affected && unclear
	}
	if len(fixes) > 0 {
		result.Notices = append(result.Notices, t.rebuild(component, slices.MaxFunc(fixes, version.Compare)))
	}
	if byHand {
		result.Notices = append(result.Notices, t.compareByHand(component))
	}
	return result
}

// suspected reports whether the threat can be about the runtime although no
// record names it. The record may be missing, or name only a bundled library.
func (t zeroWireThreat) suspected() bool {
	return (len(t.item.Details.CVEs) > 0 || t.item.names(t.runtime)) && !t.item.aboutAnother(t.runtime)
}

func (t zeroWireThreat) rebuild(component model.Component, fix string) model.Notice {
	return model.Notice{
		Title: "Rebuild to pick up " + t.runtime.label + " " + fix,
		Detail: fmt.Sprintf("%s is declared as %q, which moves with each release. Images built earlier may still contain the flaw described in %q.",
			t.runtime.label, strings.TrimPrefix(component.String(), component.Name+"@"), t.item.Title),
		URL: t.item.URL, Path: component.Path,
	}
}

func (t zeroWireThreat) compareByHand(component model.Component) model.Notice {
	return model.Notice{
		Title:  t.item.Title,
		Detail: fmt.Sprintf("Compare %s with the briefing by hand. The CVE record does not settle which %s release is safe for it.", component, t.runtime.label),
		URL:    t.item.URL, Path: component.Path, Advisories: t.item.Details.CVEs,
	}
}

func (r cveRecord) advisory(item zeroWireItem) model.Advisory {
	summary := r.Containers.CNA.Title
	if summary == "" {
		summary = item.Title
	}
	return model.Advisory{
		ID: r.Metadata.ID, Summary: summary, URL: "https://www.cve.org/CVERecord?id=" + r.Metadata.ID,
		Severity: r.severity(), Published: r.Metadata.Published, Sources: []string{"zero-wire"}, Briefing: item.URL,
	}
}
