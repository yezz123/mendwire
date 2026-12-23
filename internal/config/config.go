// Package config loads and validates mendwire.yml.
//
// The same file format serves two purposes. In an application repository it
// tunes `mendwire check`. In the central repository it also lists the
// repositories that `mendwire run` looks after.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/goccy/go-yaml"

	"github.com/yezz123/mendwire/internal/glob"
	"github.com/yezz123/mendwire/internal/inventory"
	"github.com/yezz123/mendwire/internal/model"
)

// FileNames lists the names Discover looks for, in order.
var FileNames = []string{"mendwire.yml", "mendwire.yaml", ".mendwire.yml", ".mendwire.yaml"}

// Mode says how far Mendwire may go on its own.
type Mode string

// Modes. ModeReport is the default and never writes to a repository.
const (
	ModeReport      Mode = "report"
	ModePullRequest Mode = "pull-request"
)

// Config is the whole file.
type Config struct {
	Version int  `yaml:"version"`
	Mode    Mode `yaml:"mode"`

	// FailOn is the lowest severity that fails a check.
	FailOn string `yaml:"fail_on"`
	// IgnoreUnfixed leaves findings without a published fix out of the verdict.
	IgnoreUnfixed bool `yaml:"ignore_unfixed"`

	Sources Sources `yaml:"sources"`
	// Watch adds repositories whose own advisories are read directly.
	Watch []Watch `yaml:"watch"`
	// PrivatePackages are never sent to an outside service.
	PrivatePackages []string `yaml:"private_packages"`
	ExcludePaths    []string `yaml:"exclude_paths"`
	// ProductionGroups names groups of development packages that run in
	// production all the same.
	ProductionGroups []string `yaml:"production_groups"`
	Ignore           []Ignore `yaml:"ignore"`

	Repositories []Repository `yaml:"repositories"`
	Limits       Limits       `yaml:"limits"`
	// Providers run models that are not from Anthropic.
	Providers []Provider `yaml:"providers"`
	Agent     Agent      `yaml:"agent"`
	Triage    Triage     `yaml:"triage"`
	Tracker   Tracker    `yaml:"tracker"`
	Scanners  Scanners   `yaml:"scanners"`
}

// Scanners turns on other tools for `mendwire run`. They need Docker.
type Scanners struct {
	Trivy    bool `yaml:"trivy"`    // more about known vulnerabilities
	Gitleaks bool `yaml:"gitleaks"` // secrets in the files
	Zizmor   bool `yaml:"zizmor"`   // unsafe GitHub Actions workflows
}

// Sources switches advisory feeds on and off.
type Sources struct {
	OSV      bool `yaml:"osv"`
	ZeroWire bool `yaml:"zero_wire"`
	Vendor   bool `yaml:"vendor"`
	// KEV and EPSS add what is known about attacks to the findings.
	KEV  bool `yaml:"kev"`
	EPSS bool `yaml:"epss"`
}

// Watch names a repository that publishes advisories for some packages.
type Watch struct {
	Repository string   `yaml:"repository"`
	Ecosystem  string   `yaml:"ecosystem"`
	Packages   []string `yaml:"packages"`
}

// Ignore accepts a known risk, optionally for one package and until a date.
type Ignore struct {
	ID      string `yaml:"id"`
	Package string `yaml:"package"`
	// Path limits an entry for a scanner's rule, such as zizmor/artipacked, to
	// some files.
	Path string `yaml:"path"`
	// Repository limits the entry to one of the configured repositories.
	Repository string `yaml:"repository"`
	Reason     string `yaml:"reason"`
	Until      Date   `yaml:"until"`
}

// Matches reports whether the entry covers a finding on the given day. The
// entry still applies on its last day.
func (i Ignore) Matches(finding model.Finding, now time.Time) bool {
	if i.expired(now) {
		return false
	}
	if i.Package != "" && !glob.Match(i.Package, finding.Component.Name) {
		return false
	}
	return slices.Contains(finding.Advisory.IDs(), i.ID)
}

func (i Ignore) expired(now time.Time) bool {
	return !i.Until.IsZero() && !now.Before(i.Until.AddDate(0, 0, 1))
}

// Covers reports whether the entry accepts a weakness on the given day.
func (i Ignore) Covers(weakness model.Weakness, now time.Time) bool {
	return !i.expired(now) && i.ID == weakness.ID() && (i.Path == "" || glob.Match(i.Path, weakness.File))
}

// Reading returns how to read the files of a repository. Its own settings add to
// those for all repositories.
func (c Config) Reading(repository Repository) inventory.Options {
	return inventory.Options{
		Exclude:    slices.Concat(c.ExcludePaths, repository.ExcludePaths),
		Production: slices.Concat(c.ProductionGroups, repository.ProductionGroups),
	}
}

// IgnoredIn returns the entries that apply to a repository. Without a name, it
// returns those that apply everywhere.
func (c Config) IgnoredIn(repository string) []Ignore {
	var entries []Ignore
	for _, entry := range c.Ignore {
		if entry.Repository == "" || entry.Repository == repository {
			entries = append(entries, entry)
		}
	}
	return entries
}

// Repository is one project that `mendwire run` looks after.
type Repository struct {
	Name   string `yaml:"name"`
	Branch string `yaml:"branch"`
	// Owner is the GitHub user who looks after new issues about the project.
	Owner string `yaml:"owner"`
	// Notes is a text file with facts about the project for the agent. Its path
	// starts at the folder of this configuration.
	Notes string `yaml:"notes"`
	// Facts is what the notes say. Load reads them.
	Facts string `yaml:"-"`
	// Test holds shell commands that must pass before a fix is proposed.
	Test             []string `yaml:"test"`
	ExcludePaths     []string `yaml:"exclude_paths"`
	ProductionGroups []string `yaml:"production_groups"`
}

// Limits caps what one run may do.
type Limits struct {
	// PullRequests is the most fixes prepared per repository in one run.
	PullRequests int `yaml:"pull_requests"`
	// AgentRuns is the most times the agent starts per repository in one run.
	AgentRuns int `yaml:"agent_runs"`
	// Parallel is how many repositories are handled at once.
	Parallel    int           `yaml:"parallel"`
	TestTimeout time.Duration `yaml:"test_timeout"`
}

// Agent configures the fallback used when a plain version bump is not enough.
type Agent struct {
	Enabled bool   `yaml:"enabled"`
	Model   string `yaml:"model"`
	// Attempts is how often the agent may try, seeing the test output each time.
	Attempts     int           `yaml:"attempts"`
	MaxBudgetUSD float64       `yaml:"max_budget_usd"`
	Timeout      time.Duration `yaml:"timeout"`
}

// Triage configures the agent that finds out which findings matter.
type Triage struct {
	Mode  TriageMode `yaml:"mode"`
	Model string     `yaml:"model"`
	// MaxBudgetUSD is the most that all questions of one run may cost together.
	MaxBudgetUSD float64       `yaml:"max_budget_usd"`
	Timeout      time.Duration `yaml:"timeout"`
}

// TriageMode says how much the agent's answers count.
type TriageMode string

// Triage modes. Each one also does what the ones before it do.
const (
	TriageOff     TriageMode = "off"
	TriageWatch   TriageMode = "watch"   // answers are only in the run's summary
	TriageSuggest TriageMode = "suggest" // answers are also in issues and pull requests
	TriageLead    TriageMode = "lead"    // answers also decide what is fixed first
)

// Asks reports whether the agent runs.
func (m TriageMode) Asks() bool { return m != TriageOff }

// Shows reports whether answers appear outside the run's summary.
func (m TriageMode) Shows() bool { return m == TriageSuggest || m == TriageLead }

// Leads reports whether answers change what is fixed first.
func (m TriageMode) Leads() bool { return m == TriageLead }

// Tracker configures the issue kept for each advisory.
type Tracker struct {
	Repository string `yaml:"repository"`
	// AllowPublic permits a public tracker, which would show everyone which
	// repositories are still vulnerable.
	AllowPublic bool `yaml:"allow_public"`
	// NewIssues is the most issues opened in one run, most urgent first.
	NewIssues int       `yaml:"new_issues"`
	Deadlines Deadlines `yaml:"deadlines"`
}

// Deadlines says in how many days a vulnerability has to be out of a project.
// Zero means that there is no deadline.
type Deadlines struct {
	// Exploited is for vulnerabilities that attackers already use.
	Exploited int `yaml:"exploited"`
	Critical  int `yaml:"critical"`
	High      int `yaml:"high"`
}

// Days returns the days that a priority allows, or 0 without a deadline.
func (d Deadlines) Days(priority model.Severity, exploited bool) int {
	switch {
	case exploited:
		return d.Exploited
	case priority == model.SeverityCritical:
		return d.Critical
	case priority == model.SeverityHigh:
		return d.High
	}
	return 0
}

// Repository returns the settings of a configured repository.
func (c Config) Repository(name string) (Repository, bool) {
	index := slices.IndexFunc(c.Repositories, func(known Repository) bool { return known.Name == name })
	if index < 0 {
		return Repository{}, false
	}
	return c.Repositories[index], true
}

// Owner returns who looks after a repository, or "".
func (c Config) Owner(repository string) string {
	known, _ := c.Repository(repository)
	return known.Owner
}

// Date is a calendar day written as YYYY-MM-DD.
type Date struct{ time.Time }

// UnmarshalYAML implements yaml.BytesUnmarshaler.
func (d *Date) UnmarshalYAML(data []byte) error {
	text := string(bytes.Trim(bytes.TrimSpace(data), `"'`))
	parsed, err := time.Parse(time.DateOnly, text)
	if err != nil {
		return fmt.Errorf("%q is not a date like 2027-01-31", text)
	}
	d.Time = parsed
	return nil
}

// Default returns the configuration used when no file exists.
func Default() Config {
	return Config{
		Version: 1,
		Mode:    ModeReport,
		FailOn:  model.SeverityHigh.String(),
		Sources: Sources{OSV: true, ZeroWire: true, Vendor: true, KEV: true, EPSS: true},
		Limits: Limits{
			PullRequests: 5,
			AgentRuns:    3,
			Parallel:     4,
			TestTimeout:  15 * time.Minute,
		},
		Agent: Agent{
			Model:        "claude-sonnet-5-6",
			Attempts:     2,
			MaxBudgetUSD: 2,
			Timeout:      15 * time.Minute,
		},
		Triage: Triage{
			Mode:         TriageOff,
			Model:        "claude-sonnet-5-6",
			MaxBudgetUSD: 2,
			Timeout:      10 * time.Minute,
		},
		Tracker: Tracker{NewIssues: 20, Deadlines: Deadlines{Exploited: 3, Critical: 7, High: 30}},
	}
}

// Load reads and validates a file. Values it leaves out keep their defaults,
// and unknown keys are errors so that a typo cannot silently weaken a check.
func Load(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read configuration: %w", err)
	}
	config, err := Parse(path, data)
	if err != nil {
		return Config{}, err
	}
	var problems []error
	for i := range config.Repositories {
		if err := config.Repositories[i].readNotes(filepath.Dir(path)); err != nil {
			problems = append(problems, fmt.Errorf("%s: repositories[%d]: notes: %w", path, i, err))
		}
	}
	return config, errors.Join(problems...)
}

// maxNotes keeps the notes short, because the agent reads them with every
// question.
const maxNotes = 4000

func (r *Repository) readNotes(dir string) error {
	if r.Notes == "" {
		return nil
	}
	root, err := os.OpenRoot(dir) // the file has to be next to the configuration, or below
	if err != nil {
		return err
	}
	defer root.Close()
	data, err := root.ReadFile(filepath.FromSlash(r.Notes))
	switch {
	case err != nil:
		return err
	case len(data) > maxNotes:
		return fmt.Errorf("%s has %d bytes, and the limit is %d", r.Notes, len(data), maxNotes)
	}
	r.Facts = strings.TrimSpace(string(data))
	return nil
}

// Parse decodes and validates the contents of a file.
func Parse(path string, data []byte) (Config, error) {
	config := Default()
	decoder := yaml.NewDecoder(bytes.NewReader(data), yaml.Strict())
	if err := decoder.Decode(&config); err != nil && !errors.Is(err, io.EOF) {
		return Config{}, fmt.Errorf("%s: %s", path, yaml.FormatError(err, false, true))
	}
	if err := config.Validate(); err != nil {
		return Config{}, fmt.Errorf("%s: %w", path, err)
	}
	return config, nil
}

// Discover loads the first configuration file found in dir, or returns the
// defaults with an empty path when there is none.
func Discover(dir string) (Config, string, error) {
	for _, name := range FileNames {
		path := filepath.Join(dir, name)
		if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return Config{}, "", fmt.Errorf("find configuration: %w", err)
		}
		config, err := Load(path)
		return config, path, err
	}
	return Default(), "", nil
}

var (
	repositoryPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+$`)
	userPattern       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*$`)
)

// ValidRepository reports whether the text has the form owner/name.
func ValidRepository(name string) bool { return repositoryPattern.MatchString(name) }

// Validate reports every problem at once, so one edit can fix them all.
func (c Config) Validate() error {
	var problems []error
	check := func(ok bool, format string, args ...any) {
		if !ok {
			problems = append(problems, fmt.Errorf(format, args...))
		}
	}

	check(c.Version == 1, "version must be 1, not %d", c.Version)
	check(c.Mode == ModeReport || c.Mode == ModePullRequest, "mode must be %q or %q, not %q", ModeReport, ModePullRequest, c.Mode)
	severity, err := model.ParseSeverity(c.FailOn)
	check(err == nil && severity != model.SeverityUnknown, "fail_on must be low, medium, high or critical, not %q", c.FailOn)
	check(c.Sources.OSV || c.Sources.ZeroWire || c.Sources.Vendor, "sources: at least one must be enabled")

	for i, watch := range c.Watch {
		check(ValidRepository(watch.Repository), "watch[%d]: repository must look like owner/name, not %q", i, watch.Repository)
		check(watch.Ecosystem != "", "watch[%d]: ecosystem is required", i)
		check(len(watch.Packages) > 0, "watch[%d]: packages is required", i)
	}
	for i, ignore := range c.Ignore {
		check(ignore.ID != "", "ignore[%d]: id is required", i)
		check(ignore.Reason != "", "ignore[%d]: reason is required, so the decision can be reviewed later", i)
		check(ignore.Path == "" || strings.Contains(ignore.ID, "/"), "ignore[%d]: path only works for the rule of a scanner, such as zizmor/artipacked", i)
		check(ignore.Repository == "" || ValidRepository(ignore.Repository), "ignore[%d]: repository must look like owner/name, not %q", i, ignore.Repository)
	}
	seen := map[string]bool{}
	for i, repository := range c.Repositories {
		check(ValidRepository(repository.Name), "repositories[%d]: name must look like owner/name, not %q", i, repository.Name)
		check(!seen[repository.Name], "repositories[%d]: %s is listed twice", i, repository.Name)
		seen[repository.Name] = true
		check(repository.Owner == "" || userPattern.MatchString(repository.Owner), "repositories[%d]: owner must be a GitHub user name without @, not %q", i, repository.Owner)
	}
	check(c.Limits.PullRequests > 0, "limits.pull_requests must be at least 1")
	check(c.Limits.AgentRuns >= 0, "limits.agent_runs cannot be negative")
	check(c.Limits.Parallel > 0, "limits.parallel must be at least 1")
	check(c.Limits.TestTimeout > 0, "limits.test_timeout must be positive")
	c.checkProviders(check)
	if c.Agent.Enabled {
		_, err := c.FindModel(c.Agent.Model)
		check(err == nil, "agent.model: %v", err)
		check(c.Agent.Attempts > 0, "agent.attempts must be at least 1")
		check(c.Agent.MaxBudgetUSD > 0, "agent.max_budget_usd must be positive")
		check(c.Agent.Timeout > 0, "agent.timeout must be positive")
	}
	check(slices.Contains([]TriageMode{TriageOff, TriageWatch, TriageSuggest, TriageLead}, c.Triage.Mode),
		"triage.mode must be %q, %q, %q or %q, not %q", TriageOff, TriageWatch, TriageSuggest, TriageLead, c.Triage.Mode)
	if c.Triage.Mode.Asks() {
		_, err := c.FindModel(c.Triage.Model)
		check(err == nil, "triage.model: %v", err)
		check(c.Triage.MaxBudgetUSD > 0, "triage.max_budget_usd must be positive")
		check(c.Triage.Timeout > 0, "triage.timeout must be positive")
	}
	check(c.Tracker.Repository == "" || ValidRepository(c.Tracker.Repository), "tracker.repository must look like owner/name, not %q", c.Tracker.Repository)
	check(c.Tracker.NewIssues >= 0, "tracker.new_issues cannot be negative")
	check(min(c.Tracker.Deadlines.Exploited, c.Tracker.Deadlines.Critical, c.Tracker.Deadlines.High) >= 0, "tracker.deadlines cannot be negative")
	return errors.Join(problems...)
}

// Threshold returns FailOn as a severity. Call it on a validated configuration.
func (c Config) Threshold() model.Severity {
	severity, err := model.ParseSeverity(c.FailOn)
	if err != nil {
		return model.SeverityLow // an unreadable threshold must not hide findings
	}
	return severity
}
