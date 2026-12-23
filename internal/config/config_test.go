package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/model"
)

func TestParseKeepsDefaultsForMissingValues(t *testing.T) {
	t.Parallel()
	got, err := Parse("mendwire.yml", []byte(`
version: 1
mode: pull-request
sources:
  vendor: false
limits:
  test_timeout: 90s
repositories:
  - name: acme/shop
    test: ["go test ./..."]
ignore:
  - id: CVE-2026-1000
    reason: Not reachable
    until: 2027-01-31
`))
	if err != nil {
		t.Fatal(err)
	}
	if got.Mode != ModePullRequest || !got.Sources.OSV || !got.Sources.ZeroWire || got.Sources.Vendor || !got.Sources.KEV || !got.Sources.EPSS {
		t.Errorf("mode or sources are wrong: %+v", got)
	}
	if got.Limits.TestTimeout != 90*time.Second || got.Limits.PullRequests != 5 {
		t.Errorf("limits = %+v", got.Limits)
	}
	if want := time.Date(2027, 1, 31, 0, 0, 0, 0, time.UTC); !got.Ignore[0].Until.Equal(want) {
		t.Errorf("until = %v", got.Ignore[0].Until)
	}
}

func TestParseRejectsMistakes(t *testing.T) {
	t.Parallel()
	tests := map[string]struct{ text, want string }{
		"unknown key":        {"version: 1\nfail_onn: low\n", "fail_onn"},
		"unknown mode":       {"version: 1\nmode: merge\n", "mode must be"},
		"bad threshold":      {"version: 1\nfail_on: urgent\n", "fail_on must be"},
		"bad repository":     {"version: 1\nrepositories: [{name: shop}]\n", "owner/name"},
		"path in repository": {"version: 1\nrepositories: [{name: ../etc/passwd}]\n", "owner/name"},
		"duplicate":          {"version: 1\nrepositories: [{name: a/b}, {name: a/b}]\n", "listed twice"},
		"ignore reason":      {"version: 1\nignore: [{id: CVE-2026-1}]\n", "reason is required"},
		"bad date":           {"version: 1\nignore: [{id: CVE-2026-1, reason: x, until: soon}]\n", "not a date"},
		"wrong version":      {"version: 2\n", "version must be 1"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := Parse("mendwire.yml", []byte(tt.text))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want one mentioning %q", err, tt.want)
			}
		})
	}
}

func TestDiscover(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	config, path, err := Discover(dir)
	if err != nil || path != "" || config.FailOn != "high" {
		t.Errorf("without a file: %+v, %q, %v", config, path, err)
	}
	file := filepath.Join(dir, ".mendwire.yml")
	if err := os.WriteFile(file, []byte("version: 1\nfail_on: low\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	config, path, err = Discover(dir)
	if err != nil || path != file || config.Threshold() != model.SeverityLow {
		t.Errorf("with a file: %+v, %q, %v", config, path, err)
	}
}

func TestIgnoreMatches(t *testing.T) {
	t.Parallel()
	finding := model.Finding{
		Component: model.Component{Name: "pillow"},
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
		{"same package", Ignore{ID: "CVE-2026-1", Package: "pillow"}, lastDay, true},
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
