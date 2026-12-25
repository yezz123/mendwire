package config

import (
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/model"
)

// The defaults on the page are the real ones, and its examples are valid.
func TestDocumentedDefaults(t *testing.T) {
	t.Parallel()
	page, err := os.ReadFile("../../docs/configuration.md")
	if err != nil {
		t.Fatal(err)
	}
	_, block, _ := strings.Cut(string(page), "```yaml\n")
	block, _, _ = strings.Cut(block, "```")
	got, err := Parse("docs/configuration.md", []byte(block))
	if err != nil {
		t.Fatal(err)
	}
	got.Watch, got.PrivatePackages, got.ExcludePaths, got.ProductionGroups, got.Ignore, got.Repositories, got.Providers = nil, nil, nil, nil, nil, nil, nil
	got.Revoked, got.Eval.Models, got.Eval.Arms, got.AskFirst.Jobs = nil, nil, nil, nil
	got.Agent.Backup, got.Triage.Backup = nil, nil
	if want := Default(); !reflect.DeepEqual(got, want) {
		t.Errorf("documented:\n%+v\ndefaults:\n%+v", got, want)
	}

	_, block, _ = strings.Cut(string(page), "   ```yaml\n   revoked:\n")
	block, _, _ = strings.Cut(block, "   ```")
	text := "version: 1\nscanners: {gitleaks: true}\nrepositories: [{name: acme/web}]\nrevoked:\n" + strings.ReplaceAll(block, "\n   ", "\n")[len("   "):]
	if got, err = Parse("docs/configuration.md", []byte(text)); err != nil || len(got.Revoked) != 1 {
		t.Errorf("the revoked secrets of the page: %+v, %v", got.Revoked, err)
	}
}

// A mistake must not hide a finding.
func TestAnUnknownThresholdIsLow(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]model.Severity{"critical": model.SeverityCritical, "hihg": model.SeverityLow} {
		if got := (Config{FailOn: text}).Threshold(); got != want {
			t.Errorf("%q is %s, want %s", text, got, want)
		}
	}
}

func TestIgnoreMatches(t *testing.T) {
	t.Parallel()
	finding := model.Finding{
		Component: model.Component{Ecosystem: model.EcosystemPyPI, Name: "typing-extensions"},
		Advisory:  model.Advisory{ID: "GHSA-1", Aliases: []string{"CVE-2026-1"}},
	}
	until := Date{time.Date(2027, 1, 31, 0, 0, 0, 0, time.UTC)}
	lastDay, dayAfter := until.Add(23*time.Hour), until.Add(24*time.Hour)
	tests := []struct {
		name   string
		ignore Ignore
		now    time.Time
		want   bool
	}{
		{"alias", Ignore{ID: "CVE-2026-1"}, lastDay, true},
		{"other advisory", Ignore{ID: "CVE-2026-2"}, lastDay, false},
		{"same package", Ignore{ID: "CVE-2026-1", Package: "typing-extensions"}, lastDay, true},
		{"same package, as people write it", Ignore{ID: "CVE-2026-1", Package: "Typing_Extensions"}, lastDay, true},
		{"other package", Ignore{ID: "CVE-2026-1", Package: "black"}, lastDay, false},
		{"last day", Ignore{ID: "CVE-2026-1", Until: until}, lastDay, true},
		{"expired", Ignore{ID: "CVE-2026-1", Until: until}, dayAfter, false},
	}
	for _, tt := range tests {
		if got := tt.ignore.Matches(finding, tt.now); got != tt.want {
			t.Errorf("%s: Matches = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestIgnoredIn(t *testing.T) {
	t.Parallel()
	cfg := Config{Ignore: []Ignore{{ID: "everywhere"}, {ID: "web", Repository: "acme/web"}, {ID: "web too", Repository: "Acme/Web"}, {ID: "api", Repository: "acme/api"}}}
	for repository, want := range map[string]string{
		"":         "everywhere",
		"acme/web": "everywhere, web, web too",
		"acme/api": "everywhere, api",
	} {
		var ids []string
		for _, entry := range cfg.IgnoredIn(repository) {
			ids = append(ids, entry.ID)
		}
		if got := strings.Join(ids, ", "); got != want {
			t.Errorf("IgnoredIn(%q) = %s, want %s", repository, got, want)
		}
	}
}

func TestDeadlinesAndOwners(t *testing.T) {
	t.Parallel()
	cfg, err := Parse("m.yml", []byte("version: 1\nrepositories: [{name: a/b, owner: sam}, {name: a/c}]\ntracker: {deadlines: {critical: 5, high: 0}}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Owner("a/b") != "sam" || cfg.Owner("A/B") != "sam" || cfg.Owner("a/c") != "" || cfg.Owner("a/d") != "" {
		t.Error("wrong owners")
	}
	for _, tt := range []struct {
		priority  model.Severity
		exploited bool
		want      int
	}{{model.SeverityCritical, true, 3}, {model.SeverityHigh, true, 3}, {model.SeverityCritical, false, 5}, {model.SeverityHigh, false, 0}, {model.SeverityMedium, false, 0}} {
		if got := cfg.Tracker.Deadlines.Days(tt.priority, tt.exploited); got != tt.want {
			t.Errorf("%s, exploited %v: %d days, want %d", tt.priority, tt.exploited, got, tt.want)
		}
	}
	if _, err := Parse("m.yml", []byte("version: 1\nrepositories: [{name: a/b, owner: '@sam'}]\ntracker: {deadlines: {high: -1}}\n")); err == nil ||
		!strings.Contains(err.Error(), "without @") || !strings.Contains(err.Error(), "deadlines cannot be negative") {
		t.Errorf("err = %v", err)
	}
}
