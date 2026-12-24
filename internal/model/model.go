// Package model holds the types shared by every stage: what a project uses,
// what is known to be vulnerable, and where the two meet.
package model

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/glob"
)

// Kind says what sort of thing a component is.
type Kind string

// Component kinds.
const (
	KindPackage Kind = "package" // a library from a language registry
	KindRuntime Kind = "runtime" // a language runtime or server, such as node
	KindOS      Kind = "os"      // a Linux distribution package
)

// Ecosystem names. Package ecosystems use the names OSV.dev defines.
const (
	EcosystemNPM       = "npm"
	EcosystemPyPI      = "PyPI"
	EcosystemGo        = "Go"
	EcosystemCrates    = "crates.io"
	EcosystemRubyGems  = "RubyGems"
	EcosystemPackagist = "Packagist"
	EcosystemRuntime   = "runtime"
)

// PackageEcosystems lists the registries that packages come from.
var PackageEcosystems = []string{
	EcosystemNPM, EcosystemPyPI, EcosystemGo, EcosystemCrates, EcosystemRubyGems, EcosystemPackagist,
}

var pythonSeparators = regexp.MustCompile(`[-_.]+`)

// PackageName writes the name of a package the way its registry compares it. On
// PyPI, Foo_Bar and foo-bar are one package (PEP 503).
func PackageName(ecosystem, name string) string {
	if ecosystem == EcosystemPyPI {
		return strings.ToLower(pythonSeparators.ReplaceAllString(name, "-"))
	}
	return name
}

// Component is one thing a project uses, at one version, declared in one place.
type Component struct {
	Kind      Kind   `json:"kind"`
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	// Path is the file that declares the component, relative to the scan root.
	Path string `json:"path"`
	// Line is the 1-based line holding the version, or 0 when unknown.
	Line int `json:"line,omitempty"`
	// Floating marks a version such as "26" that resolves to whatever is
	// newest at install or build time.
	Floating bool `json:"floating,omitempty"`
	// Scope says how the project uses the component, when the file tells.
	Scope Scope `json:"scope,omitempty"`
}

// Scope says whether a project runs a component or only develops with it.
// An empty scope means the declaring file does not say.
type Scope string

// Scopes.
const (
	ScopeRuntime     Scope = "runtime"     // runs with the project, or with one of its extras
	ScopeDevelopment Scope = "development" // only in tools for development, tests or docs
)

// Key identifies a component independently of where it is declared.
func (c Component) Key() string {
	return c.Ecosystem + "\x00" + c.Name + "\x00" + c.Version
}

// String formats the component as name@version.
func (c Component) String() string {
	if c.Version == "" {
		return c.Name
	}
	return c.Name + "@" + c.Version
}

// Named reports whether one of the patterns names the component, however people
// write the name. "*" matches within one part of it, as in "@acme/*".
func (c Component) Named(patterns ...string) bool {
	return slices.ContainsFunc(patterns, func(pattern string) bool {
		return glob.Match(PackageName(c.Ecosystem, pattern), PackageName(c.Ecosystem, c.Name))
	})
}

// CompareComponents orders components by path, ecosystem, name and version.
func CompareComponents(a, b Component) int {
	return cmp.Or(
		strings.Compare(a.Path, b.Path),
		strings.Compare(a.Ecosystem, b.Ecosystem),
		strings.Compare(a.Name, b.Name),
		strings.Compare(a.Version, b.Version),
		cmp.Compare(a.Line, b.Line),
	)
}

// Advisory describes one vulnerability.
type Advisory struct {
	ID        string    `json:"id"`
	Aliases   []string  `json:"aliases,omitempty"`
	Summary   string    `json:"summary"`
	URL       string    `json:"url"`
	Severity  Severity  `json:"severity"`
	Published time.Time `json:"published,omitzero"`
	// Sources names the feeds that reported the advisory.
	Sources []string `json:"sources"`
	// Briefing links to a Zero Wire briefing. Its presence marks a threat
	// that needs attention first.
	Briefing string `json:"briefing,omitempty"`
	// Exploited is CISA's entry when attackers are known to use the
	// vulnerability.
	Exploited *Exploited `json:"exploited,omitempty"`
	// EPSS estimates how likely attacks are in the next 30 days.
	EPSS *EPSS `json:"epss,omitempty"`
}

// Exploited is an entry in CISA's catalog of known exploited vulnerabilities.
type Exploited struct {
	// Added is the day CISA listed the vulnerability, as YYYY-MM-DD.
	Added string `json:"added,omitempty"`
	// Ransomware marks a vulnerability known to be used in ransomware
	// campaigns.
	Ransomware bool `json:"ransomware,omitempty"`
}

// EPSS is a score from FIRST's Exploit Prediction Scoring System. It changes
// every day.
type EPSS struct {
	// Score is the chance of attacks in the next 30 days, from 0 to 1.
	Score float64 `json:"score"`
	// Percentile is the share of scored vulnerabilities with a lower score.
	Percentile float64 `json:"percentile"`
	// Date is the day of the score, as YYYY-MM-DD.
	Date string `json:"date,omitempty"`
}

// IDs returns the advisory's ID and aliases without duplicates.
func (a Advisory) IDs() []string {
	ids := append([]string{a.ID}, a.Aliases...)
	slices.Sort(ids)
	return slices.Compact(ids)
}

// FormerIDs lists what the vulnerability can have been called before it got its
// ID. Another CVE number is another vulnerability of the same advisory.
func (a Advisory) FormerIDs() []string {
	return slices.DeleteFunc(slices.Clone(a.Aliases), func(id string) bool { return strings.HasPrefix(id, "CVE-") })
}

// Finding is a component affected by an advisory.
type Finding struct {
	Component Component `json:"component"`
	Advisory  Advisory  `json:"advisory"`
	// FixedVersion is the nearest version that fixes the advisory, or empty
	// when no fix has been published.
	FixedVersion string `json:"fixed_version,omitempty"`
}

// CompareFindings puts the most pressing findings first.
func CompareFindings(a, b Finding) int {
	return cmp.Or(
		cmp.Compare(boolRank(b.Advisory.Briefing != ""), boolRank(a.Advisory.Briefing != "")),
		cmp.Compare(b.Advisory.Severity, a.Advisory.Severity),
		cmp.Compare(boolRank(b.FixedVersion != ""), boolRank(a.FixedVersion != "")),
		CompareComponents(a.Component, b.Component),
		strings.Compare(a.Advisory.ID, b.Advisory.ID),
	)
}

// Notice is something a person should look at that is not a confirmed match,
// so it never fails a check.
type Notice struct {
	Title  string `json:"title"`
	Detail string `json:"detail"`
	URL    string `json:"url,omitempty"`
	Path   string `json:"path,omitempty"`
	// Advisories lists the IDs the notice is about. The notice is dropped when
	// another source confirms one of them.
	Advisories []string `json:"advisories,omitempty"`
}

func boolRank(value bool) int {
	if value {
		return 1
	}
	return 0
}

// SameName compares package names the way people write them: "PyYAML" and
// "pyyaml", or "typing_extensions" and "typing-extensions".
func SameName(a, b string) bool {
	plain := strings.NewReplacer("_", "-", ".", "-")
	return strings.EqualFold(plain.Replace(a), plain.Replace(b))
}
