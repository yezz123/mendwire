package fix

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/scan"
)

// A vulnerability is resolved when what took the place of the old version does
// not have it. Each scan lists the versions with their vulnerabilities. The plan is
// about all of them but CVE-9, and a question mark says that no version fixes it.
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
				finding := model.Finding{Component: component, FixedVersion: "99.0.0", Advisory: model.Advisory{ID: id}}
				if name, unsolved := strings.CutSuffix(id, "?"); unsolved {
					finding.FixedVersion, finding.Advisory.ID = "", name
				}
				result.Findings = append(result.Findings, finding)
			}
		}
		return result
	}
	for _, tt := range []struct {
		name, before, after, resolved string
		status                        Status
		left                          string
	}{
		{"everything", "11.3.0 CVE-1 CVE-2", "13.0.0", "11.3.0 CVE-1, 11.3.0 CVE-2", StatusFixed, ""},
		{"the new version has one of them", "11.3.0 CVE-1 CVE-2", "12.1.0 CVE-2", "11.3.0 CVE-1", StatusPartial, "CVE-2"},
		{"the new version has the same", "11.3.0 CVE-1", "12.1.0 CVE-1", "", StatusFailed, "CVE-1"},
		{"two versions become one that has it", "1.0.0 CVE-1, 1.0.2 CVE-1", "1.0.5 CVE-1", "", StatusFailed, "CVE-1"},
		{"the lower release line is fixed", "1.0.0 CVE-1, 2.0.0 CVE-1", "1.1.0, 2.0.1 CVE-1", "1.0.0 CVE-1", StatusPartial, ""},
		{"the higher release line is fixed", "1.0.0 CVE-1, 2.0.0 CVE-1", "1.0.5 CVE-1, 2.0.4", "2.0.0 CVE-1", StatusPartial, ""},
		{"one version stays", "1.0.0 CVE-1, 2.0.0 CVE-1", "1.1.0, 2.0.0 CVE-1", "1.0.0 CVE-1", StatusPartial, ""},
		{"only a version that has it is left", "1.0.0 CVE-1, 2.0.0 CVE-1", "2.0.0 CVE-1", "", StatusFailed, "CVE-1"},
		{"only a good version is left", "1.0.0 CVE-1, 2.0.4", "2.0.4", "1.0.0 CVE-1", StatusFixed, ""},
		{"it moves past a good version", "1.0.0 CVE-1, 1.2.0", "1.2.0, 2.0.1 CVE-1", "", StatusFailed, "CVE-1"},
		{"an older version has it", "2.0.0 CVE-1", "1.0.0, 1.9.0 CVE-1", "", StatusFailed, "CVE-1"},
		{"the package is gone", "1.0.0 CVE-1", "", "1.0.0 CVE-1", StatusFixed, ""},
		{"numbers that look alike", "6.0.0 CVE-15, 56.0.0 CVE-1", "6.0.0 CVE-15, 57.0.0", "56.0.0 CVE-1", StatusPartial, "CVE-15"},
		{"another one stays", "1.0.0 CVE-1 CVE-9", "1.1.0 CVE-9", "1.0.0 CVE-1", StatusFixed, "CVE-9"},
		{"another one stays twice", "1.0.0 CVE-1 CVE-9, 2.0.0 CVE-9", "1.1.0 CVE-9, 2.0.0 CVE-9", "1.0.0 CVE-1", StatusFixed, "CVE-9"},
		{"another one stays in one release line", "1.0.0 CVE-1 CVE-9, 2.0.0 CVE-9", "1.1.0, 2.0.0 CVE-9", "1.0.0 CVE-1", StatusFixed, ""},
		{"another one goes too", "1.0.0 CVE-1 CVE-9", "1.1.0", "1.0.0 CVE-1", StatusFixed, ""},
		{"another one has no fix", "1.0.0 CVE-1 CVE-9?", "1.1.0 CVE-9?", "1.0.0 CVE-1", StatusFixed, ""},
		{"another one has a fix only for the old version", "1.0.0 CVE-1 CVE-9", "3.0.0 CVE-9?", "1.0.0 CVE-1", StatusFixed, "CVE-9"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			before := read(tt.before)
			fixer := &Fixer{Scan: func(context.Context, string) (scan.Result, error) { return read(tt.after), nil }}
			wanted := slices.DeleteFunc(slices.Clone(before.Findings), func(finding model.Finding) bool { return finding.Advisory.ID == "CVE-9" })
			outcome, err := fixer.Verify(context.Background(), "", Plans(wanted)[0], before)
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
			if got := strings.Join(outcome.Files["uv.lock"].Left, " "); got != tt.left {
				t.Errorf("%q is left, want %q", got, tt.left)
			}
		})
	}
}

// The files of a project can have different versions of a package, and the
// vulnerabilities of other packages say nothing about it.
func TestEffectOnEachFile(t *testing.T) {
	t.Parallel()
	read := func(installed map[string]string) scan.Result {
		result := scan.Result{Files: slices.Sorted(maps.Keys(installed))}
		for _, file := range result.Files {
			for _, component := range []model.Component{{Ecosystem: "PyPI", Name: "pillow"}, {Ecosystem: "PyPI", Name: "other"}, {Ecosystem: "npm", Name: "pillow"}} {
				component.Version, component.Path = installed[file], file
				finding := model.Finding{Component: component, FixedVersion: "3.0.0", Advisory: model.Advisory{ID: "CVE of " + component.Name + " in " + component.Ecosystem}}
				result.Found, result.Findings = append(result.Found, component), append(result.Findings, finding)
			}
		}
		return result
	}
	before := read(map[string]string{"a/uv.lock": "1.0.0", "b/uv.lock": "2.0.0", "c/uv.lock": "1.0.0"})
	after := read(map[string]string{"a/uv.lock": "1.0.4", "b/uv.lock": "2.0.0", "c/uv.lock": "1.0.0"})
	plan := Plan{Ecosystem: "PyPI", Name: "pillow", Targets: []Target{{Path: "a/uv.lock"}, {Path: "b/uv.lock"}}, Findings: before.Findings[:1]}
	fixer := &Fixer{Scan: func(context.Context, string) (scan.Result, error) { return after, nil }}
	outcome, err := fixer.Verify(t.Context(), "", plan, before)
	want := map[string]Effect{
		"a/uv.lock": {Installed: []string{"1.0.4"}, Gone: []string{"1.0.0"}, Left: []string{"CVE of pillow in PyPI"}},
		"b/uv.lock": {Installed: []string{"2.0.0"}, Left: []string{"CVE of pillow in PyPI"}},
	}
	if err != nil || !reflect.DeepEqual(outcome.Files, want) {
		t.Errorf("got %+v, want %+v, error = %v", outcome.Files, want, err)
	}
}

func TestNewEffect(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct{ old, now, installed, gone string }{
		"one of two":   {"7.0.39 8.4.21", "7.0.39 8.4.31", "8.4.31", "8.4.21"},
		"both":         {"2.0.0 1.0.0", "2.0.4 1.1.0", "1.1.0 2.0.4", "1.0.0 2.0.0"},
		"only removed": {"1.9.0 2.0.0", "1.9.0", "1.9.0", "2.0.0"},
		"all removed":  {"1.0.0", "", "", "1.0.0"},
		"nothing":      {"1.0.0", "1.0.0", "1.0.0", ""},
	} {
		got := newEffect(strings.Fields(tt.old), strings.Fields(tt.now))
		if strings.Join(got.Installed, " ") != tt.installed || strings.Join(got.Gone, " ") != tt.gone {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestEffectFixes(t *testing.T) {
	t.Parallel()
	finding := func(installed, fixed, id string, aliases ...string) model.Finding {
		return model.Finding{Component: model.Component{Version: installed}, FixedVersion: fixed, Advisory: model.Advisory{ID: id, Aliases: aliases}}
	}
	for name, tt := range map[string]struct {
		effect  Effect
		finding model.Finding
		want    bool
	}{
		"the fix is in":                  {Effect{Installed: []string{"2.0.1"}, Gone: []string{"1.0.0"}}, finding("1.0.0", "2.0.1", "CVE-1"), true},
		"more than the fix is in":        {Effect{Installed: []string{"2.0.1"}, Gone: []string{"1.0.0"}}, finding("1.0.0", "1.2.6", "CVE-1"), true},
		"it needs a newer version":       {Effect{Installed: []string{"2.0.1"}, Gone: []string{"1.0.0"}}, finding("1.0.0", "2.0.2", "CVE-1"), false},
		"the lower release line":         {Effect{Installed: []string{"1.2.5", "2.0.1"}, Gone: []string{"1.0.0", "2.0.0"}}, finding("1.0.0", "1.2.5", "CVE-1"), true},
		"the lower release line lacks":   {Effect{Installed: []string{"1.2.5", "2.0.1"}, Gone: []string{"1.0.0", "2.0.0"}}, finding("1.0.0", "1.2.6", "CVE-1"), false},
		"the higher release line lacks":  {Effect{Installed: []string{"1.2.5", "2.0.1"}, Gone: []string{"1.0.0", "2.0.0"}}, finding("2.0.0", "2.0.2", "CVE-1"), false},
		"the scan still reported it":     {Effect{Installed: []string{"3.0.0"}, Gone: []string{"1.0.0"}, Left: []string{"CVE-1"}}, finding("1.0.0", "1.2.6", "CVE-1"), false},
		"it had another ID then":         {Effect{Installed: []string{"3.0.0"}, Gone: []string{"1.0.0"}, Left: []string{"GHSA-1"}}, finding("1.0.0", "1.2.6", "CVE-1", "GHSA-1"), false},
		"another CVE of its advisory":    {Effect{Installed: []string{"3.0.0"}, Gone: []string{"1.0.0"}, Left: []string{"CVE-2"}}, finding("1.0.0", "1.2.6", "CVE-1", "CVE-2"), true},
		"the package is no longer there": {Effect{Gone: []string{"1.0.0"}}, finding("1.0.0", "1.2.6", "CVE-1"), true},
		"its version stays":              {Effect{Installed: []string{"8.4.31"}, Gone: []string{"8.4.21"}}, finding("7.0.39", "8.4.31", "CVE-1"), false},
		"another version stays":          {Effect{Installed: []string{"8.4.31"}, Gone: []string{"8.4.21"}}, finding("8.4.21", "8.4.31", "CVE-1"), true},
		"only an older one stays":        {Effect{Installed: []string{"1.9.0"}, Gone: []string{"2.0.0"}}, finding("2.0.0", "2.0.4", "CVE-1"), true},
		"and has the vulnerability":      {Effect{Installed: []string{"1.9.0"}, Gone: []string{"2.0.0"}, Left: []string{"CVE-1"}}, finding("2.0.0", "2.0.4", "CVE-1"), false},
		"only a newer one stays":         {Effect{Installed: []string{"2.0.0"}, Gone: []string{"1.0.0"}}, finding("1.0.0", "2.0.4", "CVE-1"), false},
		"another release line, newer":    {Effect{Installed: []string{"3.1.2"}, Gone: []string{"3.0.4"}}, finding("9.0.4", "9.0.5", "CVE-1"), false},
		"another release line, older":    {Effect{Installed: []string{"9.0.5"}, Gone: []string{"9.0.3"}}, finding("3.0.5", "3.1.2", "CVE-1"), false},
	} {
		if got := tt.effect.Fixes(tt.finding); got != tt.want {
			t.Errorf("%s: %t, want %t", name, got, tt.want)
		}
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
	plan := Plan{Ecosystem: "npm", Name: "b", Targets: []Target{{Path: "package-lock.json"}}}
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
		outcome := Outcome{Installed: newVersions(plan, tt.before, tt.after)}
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
