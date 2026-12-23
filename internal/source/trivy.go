package source

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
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
	results := slices.Clone(t.results)
	for i, report := range results {
		ecosystem, kind := trivyEcosystem(report)
		results[i].Vulnerabilities = slices.DeleteFunc(slices.Clone(report.Vulnerabilities), func(entry trivyVulnerability) bool {
			_, found := trivyComponent(components, kind, ecosystem, trivyName(ecosystem, entry.Name), trivyVersion(kind, entry.InstalledVersion), report.Target)
			return !found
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
	for _, report := range t.results {
		ecosystem, kind := trivyEcosystem(report)
		for _, entry := range report.Vulnerabilities {
			if strings.TrimSpace(entry.ID) == "" || strings.TrimSpace(entry.Name) == "" {
				continue
			}
			name, installed := trivyName(ecosystem, entry.Name), trivyVersion(kind, entry.InstalledVersion)
			component, found := trivyComponent(components, kind, ecosystem, name, installed, report.Target)
			if _, known := trivyComponent(t.before, kind, ecosystem, name, installed, report.Target); known && !found {
				continue
			}
			if !found {
				component = model.Component{Kind: kind, Ecosystem: ecosystem, Name: name, Version: installed, Path: report.Target}
				if len(entry.Locations) > 0 && entry.Locations[0].StartLine > 0 {
					component.Line = entry.Locations[0].StartLine
				}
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
				Component: component, Advisory: advisory, Fixed: nearestFix(kind, entry.FixedVersion, installed), Report: true,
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

// trivyEcosystem returns the ecosystem and kind of the packages in a result.
func trivyEcosystem(report trivyResult) (string, model.Kind) {
	if report.Class == "os-pkgs" {
		return report.Type, model.KindOS
	}
	if ecosystem, known := trivyEcosystems[report.Type]; known {
		return ecosystem, model.KindPackage
	}
	return report.Type, model.KindPackage
}

var pythonSeparators = regexp.MustCompile(`[-_.]+`)

// trivyName writes a package name the way the inventory does.
func trivyName(ecosystem, name string) string {
	name = strings.TrimSpace(name)
	if ecosystem == model.EcosystemPyPI {
		return strings.ToLower(pythonSeparators.ReplaceAllString(name, "-"))
	}
	return name
}

// trivyVersion writes a version the way the inventory does: Trivy keeps the
// "v" of Go modules, which the inventory drops.
func trivyVersion(kind model.Kind, value string) string {
	value = strings.TrimSpace(value)
	if kind == model.KindPackage {
		return strings.TrimPrefix(value, "v")
	}
	return value
}

// trivyComponent finds the inventory's component for an entry: the one in the
// same file, or else the only one with that name and version. Trivy names
// distributions differently, so operating system packages are matched by name
// and version alone.
func trivyComponent(components []model.Component, kind model.Kind, ecosystem, name, installed, target string) (model.Component, bool) {
	var candidates []model.Component
	for _, component := range components {
		sameEcosystem := component.Ecosystem == ecosystem || kind == model.KindOS
		if component.Kind == kind && sameEcosystem && component.Name == name && component.Version == installed {
			candidates = append(candidates, component)
		}
	}
	slices.SortFunc(candidates, model.CompareComponents)
	if index := slices.IndexFunc(candidates, func(component model.Component) bool { return component.Path == target }); index >= 0 {
		return candidates[index], true
	}
	if len(candidates) == 1 {
		return candidates[0], true
	}
	return model.Component{}, false
}

// nearestFix picks, from Trivy's comma-separated fixed versions, the lowest one
// above the installed version. Trivy compares versions the way each
// distribution does, so when none looks higher here, as with Debian's
// "+deb12u1", the highest one Trivy named is kept rather than none.
func nearestFix(kind model.Kind, fixed, installed string) string {
	nearest, highest := "", ""
	for candidate := range strings.SplitSeq(fixed, ",") {
		candidate = trivyVersion(kind, candidate)
		if candidate == "" {
			continue
		}
		if highest == "" || version.Compare(candidate, highest) > 0 {
			highest = candidate
		}
		if version.Compare(candidate, installed) > 0 && (nearest == "" || version.Compare(candidate, nearest) < 0) {
			nearest = candidate
		}
	}
	return cmp.Or(nearest, highest)
}

// httpsURL returns the address when it is an absolute HTTPS URL, or "".
func httpsURL(value string) string {
	parsed, err := url.Parse(strings.TrimSpace(value))
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
		return ""
	}
	return parsed.String()
}
