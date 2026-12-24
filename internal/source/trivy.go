package source

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/version"
)

// trivyEcosystems maps Trivy's package types to the ecosystems OSV names.
// Types that are missing keep Trivy's name, so their findings still appear.
var trivyEcosystems = map[string]string{
	"npm": model.EcosystemNPM, "pnpm": model.EcosystemNPM, "yarn": model.EcosystemNPM, "bun": model.EcosystemNPM, "node-pkg": model.EcosystemNPM,
	"uv": model.EcosystemPyPI, "pip": model.EcosystemPyPI, "pipenv": model.EcosystemPyPI, "poetry": model.EcosystemPyPI, "pdm": model.EcosystemPyPI, "python-pkg": model.EcosystemPyPI,
	"gomod": model.EcosystemGo, "gobinary": model.EcosystemGo,
	"cargo": model.EcosystemCrates, "rustbinary": model.EcosystemCrates,
	"bundler": model.EcosystemRubyGems, "gemspec": model.EcosystemRubyGems,
	"composer": model.EcosystemPackagist, "composer-vendor": model.EcosystemPackagist,
}

// Trivy reads a report that Trivy wrote with --format json, so its findings
// join Mendwire's own. The report is read as untrusted input.
type Trivy struct {
	results []trivyResult
	before  []model.Component
}

// Without leaves out the files for which skip returns true.
func (t *Trivy) Without(skip func(path string) bool) *Trivy {
	return &Trivy{
		results: slices.DeleteFunc(slices.Clone(t.results), func(result trivyResult) bool { return skip(result.Target) }),
		before:  t.before,
	}
}

// After returns the report for later scans of the same checkout. Trivy wrote it
// before anything changed, so an entry about one of these components no longer
// counts once that component is gone.
func (t *Trivy) After(before []model.Component) *Trivy {
	return &Trivy{results: t.results, before: before}
}

// About keeps only the entries about these components. It says what a report
// means for another version of the project, one that Trivy has not seen: only
// what both versions have is known to be vulnerable in both.
func (t *Trivy) About(components []model.Component) *Trivy {
	results, known := slices.Clone(t.results), byRelease(components)
	for i, report := range results {
		results[i].Vulnerabilities = slices.DeleteFunc(slices.Clone(report.Vulnerabilities), func(entry trivyVulnerability) bool {
			return len(known[releaseOf(report.component(entry))]) == 0
		})
	}
	return &Trivy{results: results, before: t.before}
}

type trivyResult struct {
	Target          string               `json:"Target"`
	Class           string               `json:"Class"`
	Type            string               `json:"Type"`
	Vulnerabilities []trivyVulnerability `json:"Vulnerabilities"`
}

type trivyVulnerability struct {
	ID               string   `json:"VulnerabilityID"`
	VendorIDs        []string `json:"VendorIDs"`
	Name             string   `json:"PkgName"`
	InstalledVersion string   `json:"InstalledVersion"`
	FixedVersion     string   `json:"FixedVersion"`
	Title            string   `json:"Title"`
	PrimaryURL       string   `json:"PrimaryURL"`
	Severity         string   `json:"Severity"`
	Published        string   `json:"PublishedDate"`
	Locations        []struct {
		StartLine int `json:"StartLine"`
	} `json:"Locations"`
}

// NewTrivy reads a JSON report. Only reports in schema version 2 are accepted.
func NewTrivy(data []byte) (*Trivy, error) {
	var report struct {
		SchemaVersion int           `json:"SchemaVersion"`
		Results       []trivyResult `json:"Results"`
	}
	if err := json.Unmarshal(data, &report); err != nil {
		return nil, fmt.Errorf("read the Trivy report: %w", err)
	}
	if report.SchemaVersion != 2 {
		return nil, fmt.Errorf("the Trivy report has schema version %d; only version 2 is understood", report.SchemaVersion)
	}
	return &Trivy{results: report.Results}, nil
}

// Name implements Source.
func (*Trivy) Name() string { return "trivy" }

// Find implements Source. Each entry is attached to the component that the
// inventory found in the same file, so that both reports of a vulnerability
// merge into one finding. An entry that matches no component is reported on a
// component of its own, never dropped.
func (t *Trivy) Find(_ context.Context, components []model.Component) (Result, error) {
	var result Result
	now, before := byRelease(components), byRelease(t.before)
	for _, report := range t.results {
		for _, entry := range report.Vulnerabilities {
			if strings.TrimSpace(entry.ID) == "" || strings.TrimSpace(entry.Name) == "" {
				continue
			}
			wanted := report.component(entry)
			component, found := sameComponent(now, wanted)
			if _, known := sameComponent(before, wanted); known && !found {
				continue
			}
			if !found {
				component = wanted
			}
			severity, _ := model.ParseSeverity(entry.Severity)
			advisory := model.Advisory{
				ID: strings.TrimSpace(entry.ID), Aliases: oneToOne(entry.VendorIDs),
				Summary: entry.Title, URL: httpsURL(entry.PrimaryURL), Severity: severity, Sources: []string{"trivy"},
			}
			if published, err := time.Parse(time.RFC3339, entry.Published); err == nil {
				advisory.Published = published.UTC()
			}
			result.Matches = append(result.Matches, Match{
				Component: component, Advisory: advisory, Fixed: nearestFix(wanted, entry.FixedVersion),
			})
		}
	}
	return result, nil
}

// oneToOne keeps the vendor IDs that name a single vulnerability. Bulletins
// such as DSA, RHSA or USN cover several, and as aliases they would join
// vulnerabilities that differ.
func oneToOne(ids []string) []string {
	var kept []string
	for _, id := range ids {
		if id = strings.TrimSpace(id); strings.HasPrefix(id, "GHSA-") {
			kept = append(kept, id)
		}
	}
	return kept
}

// component describes the package of an entry the way the inventory does.
func (r trivyResult) component(entry trivyVulnerability) model.Component {
	kind, ecosystem := model.KindPackage, cmp.Or(trivyEcosystems[r.Type], r.Type)
	if r.Class == "os-pkgs" {
		kind, ecosystem = model.KindOS, r.Type
	}
	name := model.PackageName(ecosystem, strings.TrimSpace(entry.Name))
	if ecosystem == model.EcosystemGo && name == "stdlib" { // it comes with Go, which the inventory lists as a runtime
		kind, ecosystem, name = model.KindRuntime, model.EcosystemRuntime, "go"
	}
	component := model.Component{
		Kind: kind, Ecosystem: ecosystem, Name: name, Version: trivyVersion(kind, entry.InstalledVersion), Path: r.Target,
	}
	if len(entry.Locations) > 0 {
		component.Line = max(0, entry.Locations[0].StartLine)
	}
	return component
}

// trivyVersion writes a version the way the inventory does: Trivy keeps the
// "v" of Go modules, which the inventory drops.
func trivyVersion(kind model.Kind, value string) string {
	value = strings.TrimSpace(value)
	if kind == model.KindOS {
		return value
	}
	return strings.TrimPrefix(value, "v")
}

// release is one version of a package, in whatever file.
type release struct{ ecosystem, name, version string }

// releaseOf leaves the ecosystem out for packages of the operating system,
// because Trivy names distributions differently.
func releaseOf(component model.Component) release {
	if component.Kind == model.KindOS {
		return release{name: component.Name, version: component.Version}
	}
	return release{component.Ecosystem, component.Name, component.Version}
}

// byRelease groups the components of the inventory for sameComponent.
func byRelease(components []model.Component) map[release][]model.Component {
	groups := map[release][]model.Component{}
	for _, component := range components {
		key := releaseOf(component)
		groups[key] = append(groups[key], component)
	}
	return groups
}

// sameComponent finds the inventory's component for the one in a report: the
// one in the same file, or else the only one with that name and version.
func sameComponent(components map[release][]model.Component, wanted model.Component) (model.Component, bool) {
	candidates := components[releaseOf(wanted)]
	if index := slices.IndexFunc(candidates, func(component model.Component) bool { return component.Path == wanted.Path }); index >= 0 {
		return candidates[index], true
	}
	if len(candidates) == 1 {
		return candidates[0], true
	}
	return model.Component{}, false
}

// nearestFix picks, from Trivy's comma-separated fixed versions, the lowest one
// above the installed version. Trivy knows more ways to compare versions, so
// when none looks higher here, the highest one Trivy named is kept rather than
// none.
func nearestFix(component model.Component, fixed string) string {
	var fixes []string
	// A gem has one fix written as "~> 6.1.4, >= 6.1.4.7". Its first half only
	// names the release line, and 6.1.4 itself is vulnerable.
	onlyLine := false
	for candidate := range strings.SplitSeq(fixed, ",") {
		fix := trivyVersion(component.Kind, strings.TrimLeft(candidate, "~>= "))
		if fix == "" {
			continue
		}
		if last := len(fixes) - 1; onlyLine && strings.HasPrefix(fix, fixes[last]+".") {
			fixes = fixes[:last]
		}
		fixes, onlyLine = append(fixes, fix), strings.Contains(candidate, "~>")
	}
	if len(fixes) == 0 {
		return ""
	}
	return cmp.Or(version.NearestFix(component, fixes), slices.MaxFunc(fixes, version.Order(component)))
}

// httpsURL returns the address when it is an absolute HTTPS URL, or "".
func httpsURL(value string) string {
	parsed, err := url.Parse(strings.TrimSpace(value))
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
		return ""
	}
	return parsed.String()
}
