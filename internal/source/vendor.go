package source

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"sync"

	"golang.org/x/sync/errgroup"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/glob"
	"github.com/yezz123/mendwire/internal/httpx"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/version"
)

// DefaultWatch lists widely used projects that publish advisories in their own
// repositories, often well before the shared databases pick them up.
var DefaultWatch = []config.Watch{
	{Repository: "facebook/react", Ecosystem: model.EcosystemNPM, Packages: []string{"react", "react-dom", "react-server-dom-*"}},
	{Repository: "vercel/next.js", Ecosystem: model.EcosystemNPM, Packages: []string{"next"}},
	{Repository: "vitejs/vite", Ecosystem: model.EcosystemNPM, Packages: []string{"vite"}},
	{Repository: "expressjs/express", Ecosystem: model.EcosystemNPM, Packages: []string{"express"}},
	{Repository: "axios/axios", Ecosystem: model.EcosystemNPM, Packages: []string{"axios"}},
	{Repository: "nodejs/undici", Ecosystem: model.EcosystemNPM, Packages: []string{"undici"}},
	{Repository: "fastify/fastify", Ecosystem: model.EcosystemNPM, Packages: []string{"fastify"}},
	{Repository: "honojs/hono", Ecosystem: model.EcosystemNPM, Packages: []string{"hono", "@hono/*"}},
	{Repository: "Kludex/starlette", Ecosystem: model.EcosystemPyPI, Packages: []string{"starlette"}},
	{Repository: "fastapi/fastapi", Ecosystem: model.EcosystemPyPI, Packages: []string{"fastapi"}},
	{Repository: "django/django", Ecosystem: model.EcosystemPyPI, Packages: []string{"django"}},
	{Repository: "pallets/flask", Ecosystem: model.EcosystemPyPI, Packages: []string{"flask"}},
	{Repository: "pallets/werkzeug", Ecosystem: model.EcosystemPyPI, Packages: []string{"werkzeug"}},
	{Repository: "aio-libs/aiohttp", Ecosystem: model.EcosystemPyPI, Packages: []string{"aiohttp"}},
	{Repository: "pyca/cryptography", Ecosystem: model.EcosystemPyPI, Packages: []string{"cryptography"}},
	{Repository: "python-pillow/Pillow", Ecosystem: model.EcosystemPyPI, Packages: []string{"pillow"}},
	{Repository: "psf/requests", Ecosystem: model.EcosystemPyPI, Packages: []string{"requests"}},
	{Repository: "urllib3/urllib3", Ecosystem: model.EcosystemPyPI, Packages: []string{"urllib3"}},
}

// vendorEcosystems maps GitHub's ecosystem names to OSV's.
var vendorEcosystems = map[string]string{
	"npm": model.EcosystemNPM, "pip": model.EcosystemPyPI, "go": model.EcosystemGo,
	"rust": model.EcosystemCrates, "rubygems": model.EcosystemRubyGems, "composer": model.EcosystemPackagist,
}

// Vendor reads advisories straight from the repositories that publish them.
type Vendor struct {
	github *github.Client
	watch  []config.Watch

	mu    sync.Mutex
	cache map[string][]github.SecurityAdvisory
}

// NewVendor returns the source for the given watch list.
func NewVendor(client *github.Client, watch []config.Watch) *Vendor {
	return &Vendor{github: client, watch: watch, cache: map[string][]github.SecurityAdvisory{}}
}

// Name implements Source.
func (*Vendor) Name() string { return "vendor" }

// Find implements Source. It only asks about repositories whose packages are in
// use, which keeps anonymous checks inside GitHub's rate limit.
func (v *Vendor) Find(ctx context.Context, components []model.Component) (Result, error) {
	var result Result
	var mu sync.Mutex
	group, groupContext := errgroup.WithContext(ctx)
	group.SetLimit(6)
	for _, watch := range v.watch {
		var used []model.Component
		for _, component := range components {
			if component.Ecosystem == watch.Ecosystem && !component.Floating && glob.MatchAny(watch.Packages, component.Name) {
				used = append(used, component)
			}
		}
		if len(used) == 0 {
			continue
		}
		group.Go(func() error {
			advisories, err := v.advisories(groupContext, watch.Repository)
			if httpx.HasStatus(err, http.StatusNotFound) {
				mu.Lock()
				defer mu.Unlock()
				result.Notices = append(result.Notices, model.Notice{
					Title:  "A watched repository was not found",
					Detail: fmt.Sprintf("%s may have moved, so its own advisories were not read.", watch.Repository),
				})
				return nil
			}
			if err != nil {
				return err
			}
			matches, notices := matchVendor(advisories, used)
			mu.Lock()
			defer mu.Unlock()
			result.Matches = append(result.Matches, matches...)
			result.Notices = append(result.Notices, notices...)
			return nil
		})
	}
	return result, group.Wait()
}

func (v *Vendor) advisories(ctx context.Context, repository string) ([]github.SecurityAdvisory, error) {
	v.mu.Lock()
	advisories, cached := v.cache[repository]
	v.mu.Unlock()
	if cached {
		return advisories, nil
	}
	advisories, err := v.github.SecurityAdvisories(ctx, repository)
	if err != nil {
		return nil, err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.cache[repository] = advisories
	return advisories, nil
}

func matchVendor(advisories []github.SecurityAdvisory, components []model.Component) ([]Match, []model.Notice) {
	var matches []Match
	var notices []model.Notice
	for _, advisory := range advisories {
		for _, vulnerability := range advisory.Vulnerabilities {
			affected := slices.DeleteFunc(slices.Clone(components), func(component model.Component) bool {
				return component.Ecosystem != vendorEcosystems[vulnerability.Package.Ecosystem] ||
					!sameName(component.Name, vulnerability.Package.Name)
			})
			if len(affected) == 0 {
				continue
			}
			ranges, err := version.ParseRanges(vulnerability.VulnerableRange)
			patched, readable := version.ParseList(vulnerability.PatchedVersions)
			if err == nil && !readable && slices.ContainsFunc(ranges, version.Range.Open) {
				err = fmt.Errorf("affected versions %q have no end, and patched versions %q are not versions",
					vulnerability.VulnerableRange, vulnerability.PatchedVersions)
			}
			if err != nil {
				notices = append(notices, model.Notice{
					Title:  advisory.Summary,
					Detail: fmt.Sprintf("Check %s by hand: %v.", vulnerability.Package.Name, err),
					URL:    advisory.URL,
				})
				continue
			}
			for _, component := range affected {
				span, ok := ranges.Affected(component.Version)
				if !ok || span.Open() && version.Patched(component.Version, patched) {
					continue
				}
				fixes := append(slices.Clone(patched), span.Fixed)
				matches = append(matches, Match{
					Component: component,
					Advisory:  vendorAdvisory(advisory),
					Fixed:     version.NearestFix(component.Version, fixes),
				})
			}
		}
	}
	return matches, notices
}

func vendorAdvisory(advisory github.SecurityAdvisory) model.Advisory {
	severity, err := model.ParseSeverity(advisory.Severity)
	if err != nil {
		severity = model.SeverityUnknown
	}
	result := model.Advisory{
		ID: advisory.GHSA, Summary: advisory.Summary, URL: advisory.URL,
		Severity: severity, Published: advisory.PublishedAt, Sources: []string{"vendor"},
	}
	if advisory.CVE != "" {
		result.Aliases = []string{advisory.CVE}
	}
	return result
}
