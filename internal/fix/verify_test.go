package fix

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/scan"
)

// A vulnerability is resolved when what took the place of the old version does
// not have it. Each scan lists the versions with their vulnerabilities.
func TestResolved(t *testing.T) {
	t.Parallel()
	read := func(text string) scan.Result {
		result := scan.Result{Files: []string{"uv.lock"}}
		for installed := range strings.SplitSeq(text, ",") {
			fields := strings.Fields(installed)
			if len(fields) == 0 {
				continue
			}
			component := model.Component{Ecosystem: "PyPI", Name: "pillow", Version: fields[0], Path: "uv.lock"}
			result.Found = append(result.Found, component)
			for _, id := range fields[1:] {
				result.Findings = append(result.Findings, model.Finding{Component: component, FixedVersion: "99.0.0", Advisory: model.Advisory{ID: id}})
			}
		}
		return result
	}
	for _, tt := range []struct {
		name, before, after, resolved string
		status                        Status
	}{
		{"everything", "11.3.0 CVE-1 CVE-2", "13.0.0", "11.3.0 CVE-1, 11.3.0 CVE-2", StatusFixed},
		{"the new version has one of them", "11.3.0 CVE-1 CVE-2", "12.1.0 CVE-2", "11.3.0 CVE-1", StatusPartial},
		{"the new version has the same", "11.3.0 CVE-1", "12.1.0 CVE-1", "", StatusFailed},
		{"two versions become one that has it", "1.0.0 CVE-1, 1.0.2 CVE-1", "1.0.5 CVE-1", "", StatusFailed},
		{"the lower release line is fixed", "1.0.0 CVE-1, 2.0.0 CVE-1", "1.1.0, 2.0.1 CVE-1", "1.0.0 CVE-1", StatusPartial},
		{"the higher release line is fixed", "1.0.0 CVE-1, 2.0.0 CVE-1", "1.0.5 CVE-1, 2.0.4", "2.0.0 CVE-1", StatusPartial},
		{"one version stays", "1.0.0 CVE-1, 2.0.0 CVE-1", "1.1.0, 2.0.0 CVE-1", "1.0.0 CVE-1", StatusPartial},
		{"only a version that has it is left", "1.0.0 CVE-1, 2.0.0 CVE-1", "2.0.0 CVE-1", "", StatusFailed},
		{"only a good version is left", "1.0.0 CVE-1, 2.0.4", "2.0.4", "1.0.0 CVE-1", StatusFixed},
		{"it moves past a good version", "1.0.0 CVE-1, 1.2.0", "1.2.0, 2.0.1 CVE-1", "", StatusFailed},
		{"an older version has it", "2.0.0 CVE-1", "1.0.0, 1.9.0 CVE-1", "", StatusFailed},
		{"the package is gone", "1.0.0 CVE-1", "", "1.0.0 CVE-1", StatusFixed},
		{"numbers that look alike", "6.0.0 CVE-15, 56.0.0 CVE-1", "6.0.0 CVE-15, 57.0.0", "56.0.0 CVE-1", StatusPartial},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			before := read(tt.before)
			fixer := &Fixer{Scan: func(context.Context, string) (scan.Result, error) { return read(tt.after), nil }}
			outcome, err := fixer.Verify(context.Background(), "", Plans(before.Findings)[0], before)
			if err != nil {
				t.Fatal(err)
			}
			var resolved []string
			for _, finding := range outcome.Resolved {
				resolved = append(resolved, finding.Component.Version+" "+finding.Advisory.ID)
			}
			if got := strings.Join(resolved, ", "); got != tt.resolved || outcome.Status != tt.status {
				t.Errorf("status %s, resolved %q, want %s, %q", outcome.Status, got, tt.status, tt.resolved)
			}
		})
	}
}

func TestInstalledVersions(t *testing.T) {
	t.Parallel()
	found := func(versions ...string) scan.Result {
		result := scan.Result{Found: []model.Component{
			{Ecosystem: "npm", Name: "b", Version: "9.0.0", Path: "other/package-lock.json"},
			{Ecosystem: "npm", Name: "c", Version: "9.0.0", Path: "package-lock.json"},
		}}
		for _, value := range versions {
			result.Found = append(result.Found, model.Component{Ecosystem: "npm", Name: "b", Version: value, Path: "package-lock.json"})
		}
		return result
	}
	plan := Plan{Ecosystem: "npm", Name: "b"}
	for _, tt := range []struct {
		name   string
		before scan.Result
		after  scan.Result
		want   string
	}{
		{"newer than needed", found("1.0.0"), found("1.10.0"), "1.10.0"},
		{"one of two", found("1.0.0", "2.0.0"), found("1.2.0", "2.0.0"), "1.2.0"},
		{"several", found("1.0.0"), found("1.10.0", "1.9.0"), "1.9.0, 1.10.0"},
		{"only removed", found("1.0.0", "2.0.0"), found("2.0.0"), "2.0.0"},
		{"unknown", scan.Result{}, scan.Result{}, "1.2.0"},
	} {
		outcome := Outcome{Installed: newVersions(plan, tt.before, tt.after, "package-lock.json")}
		plan := plan
		plan.Findings = []model.Finding{{FixedVersion: "1.2.0"}}
		if got := outcome.Version(plan); got != tt.want {
			t.Errorf("%s: %q, want %q", tt.name, got, tt.want)
		}
	}
}

func TestALostLockfileIsNotAFix(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write(t, dir, "package-lock.json", lock("16.0.1"))
	tools := &fakeTools{installed: []string{"npm"}, run: func(execx.Command) (string, error) {
		return "", os.Remove(filepath.Join(dir, "package-lock.json"))
	}}
	fixer := &Fixer{Runner: tools, Scan: vulnerable(map[string]string{"next": "16.0.9"})}
	before, _ := fixer.Scan(context.Background(), dir)
	if outcome, err := fixer.Apply(context.Background(), dir, Plans(before.Findings)[0], before); err == nil {
		t.Errorf("outcome = %+v", outcome)
	}
}

func TestNewFindingsAreReported(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write(t, dir, "package-lock.json", lock("16.0.1"))
	tools := &fakeTools{installed: []string{"npm"}, run: func(execx.Command) (string, error) {
		write(t, dir, "package-lock.json", `{"packages":{"node_modules/next":{"version":"16.0.9"},"node_modules/new":{"version":"1.0.0"}}}`)
		return "", nil
	}}
	outcome := apply(t, &Fixer{Runner: tools, Scan: vulnerable(map[string]string{"next": "16.0.9", "new": "2.0.0"})}, dir)
	if len(outcome.Introduced) != 1 || outcome.Introduced[0].Component.Name != "new" {
		t.Errorf("introduced = %+v", outcome.Introduced)
	}
}
