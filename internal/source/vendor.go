package source

import (
	"cmp"
	"context"
	"fmt"
	"net/http"
	"slices"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/httpx"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/parallel"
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
	cache  cache[[]github.SecurityAdvisory]
}

// NewVendor returns the source for the given watch list.
func NewVendor(client *github.Client, watch []config.Watch) *Vendor {
	return &Vendor{github: client, watch: watch}
}

// Name implements Source.
func (*Vendor) Name() string { return "vendor" }

// Find implements Source. It only asks about repositories whose packages are in
// use, which keeps anonymous checks inside GitHub's rate limit.
func (v *Vendor) Find(ctx context.Context, components []model.Component) (Result, error) {
	answers := make([]Result, len(v.watch)) // in the order of the list, whichever comes first
	err := parallel.Run(ctx, len(v.watch), 6, func(ctx context.Context, i int) (err error) {
		answers[i], err = v.ask(ctx, v.watch[i], components)
		return err
	})
	var result Result
	for _, answer := range answers {
		result.add(answer)
	}
	return result, err
}

// ask reads the advisories of one repository, when any of its packages is in use.
func (v *Vendor) ask(ctx context.Context, watch config.Watch, components []model.Component) (Result, error) {
	var used []model.Component
	for _, component := range components {
		if component.Ecosystem == watch.Ecosystem && !component.Floating && component.Named(watch.Packages...) {
			used = append(used, component)
		}
	}
	if len(used) == 0 {
		return Result{}, nil
	}
	advisories, err := v.cache.get(ctx, watch.Repository, func() ([]github.SecurityAdvisory, error) {
		return v.github.SecurityAdvisories(ctx, watch.Repository)
	})
	if httpx.HasStatus(err, http.StatusNotFound) {
		return Result{Notices: []model.Notice{{
			Title:  "A watched repository was not found",
			Detail: fmt.Sprintf("%s may have moved, so its own advisories were not read.", watch.Repository),
		}}}, nil
	}
	if err != nil {
		return Result{}, err
	}
	matches, notices := matchVendor(advisories, used)
	return Result{Matches: matches, Notices: notices}, nil
}

func matchVendor(advisories []github.SecurityAdvisory, components []model.Component) ([]Match, []model.Notice) {
	var matches []Match
	var notices []model.Notice
	for _, advisory := range advisories {
		for _, vulnerability := range advisory.Vulnerabilities {
			affected := slices.DeleteFunc(slices.Clone(components), func(component model.Component) bool {
				return component.Ecosystem != vendorEcosystems[vulnerability.Package.Ecosystem] ||
					!sameName(component.Ecosystem, component.Name, vulnerability.Package.Name)
			})
			if len(affected) == 0 {
				continue
			}
			ranges, err := version.ParseRanges(vulnerability.VulnerableRange)
			patched, readable := version.ParseList(vulnerability.PatchedVersions)
			endless := func(span version.Range) bool { return span.Fixed == "" && span.LastAffected == "" }
			if !readable && slices.ContainsFunc(ranges, endless) {
				err = cmp.Or(err, fmt.Errorf("affected versions %q have no end, and patched versions %q are not versions",
					vulnerability.VulnerableRange, vulnerability.PatchedVersions))
				ranges = slices.DeleteFunc(ranges, endless)
			}
			if err != nil {
				notices = append(notices, model.Notice{
					Title:  advisory.Summary,
					Detail: fmt.Sprintf("Check %s by hand: %v.", vulnerability.Package.Name, err),
					URL:    advisory.URL,

					Advisories: vendorAdvisory(advisory).IDs(),
				})
			}
			for _, component := range affected {
				span, ok := ranges.Affected(component.Version)
				if !ok || span.Open() && span.Patched(component.Version, patched) {
					continue
				}
				fixes := append(slices.Clone(patched), span.Fixed)
				matches = append(matches, Match{
					Component: component,
					Advisory:  vendorAdvisory(advisory),
					Fixed:     version.NearestFix(component, fixes),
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
