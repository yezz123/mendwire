package fix

import (
	"reflect"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/scan"
)

// Trivy names the fix of an older release line when the installed one has none,
// and that is no update.
func TestPlansGroupAndSkip(t *testing.T) {
	t.Parallel()
	finding := func(kind model.Kind, name, version, path, id, fixed string) model.Finding {
		return model.Finding{Component: model.Component{Kind: kind, Ecosystem: "npm", Name: name, Version: version, Path: path}, Advisory: model.Advisory{ID: id}, FixedVersion: fixed}
	}
	plans := Plans([]model.Finding{
		finding(model.KindPackage, "b", "1.0.0", "x/package-lock.json", "1", "1.2.0"),
		finding(model.KindPackage, "a", "1.0.0", "package-lock.json", "2", ""),
		finding(model.KindOS, "openssl", "3.0", "lib/apk/db/installed", "3", "3.1"),
		finding(model.KindPackage, "b", "1.0.0", "x/package-lock.json", "4", "2.0.0"),
		finding(model.KindPackage, "b", "0.9.0", "y/package-lock.json", "1", "1.2.0"),
		finding(model.KindPackage, "b", "2.0.5", "z/package-lock.json", "1", "1.2.0"),
		finding(model.KindPackage, "c", "2.0.5", "package-lock.json", "5", "1.5.1"),
		finding(model.KindPackage, "c", "2.0.5", "package-lock.json", "6", "2.0.5"),
	})
	if len(plans) != 1 || len(plans[0].Targets) != 2 {
		t.Fatalf("plans = %+v", plans)
	}
	plan := plans[0]
	if plan.Targets[0].To != "2.0.0" || plan.Targets[1].To != "1.2.0" || plan.To() != "2.0.0" {
		t.Errorf("plan = %+v", plan)
	}
	now := scan.Result{Findings: []model.Finding{
		finding(model.KindPackage, "b", "1.1.0", "x/package-lock.json", "4", "2.0.0"),
		finding(model.KindPackage, "b", "1.1.0", "x/package-lock.json", "1", "1.2.0"),
		finding(model.KindPackage, "b", "3.0.0", "x/package-lock.json", "1", ""),
		finding(model.KindPackage, "b", "2.0.5", "x/package-lock.json", "1", "1.2.0"),
		finding(model.KindPackage, "b", "0.9.0", "y/package-lock.json", "1", "1.2.0"),
		finding(model.KindPackage, "b", "0.8.0", "x/package-lock.json", "of another plan", "9.0.0"),
	}}
	wanted := newRequest("", plan, "x/package-lock.json", now)
	if len(wanted.changes) != 1 || wanted.changes[0].Version != "1.1.0" || wanted.changes[0].to != "2.0.0" {
		t.Errorf("changes = %+v", wanted.changes)
	}
	for versions, want := range map[string]bool{"": false, "1.9.0": false, "0.9.9,1.2.0": false, "1.2.0,3.0.0": true} {
		if got := plan.CrossesMajor(strings.Split(versions, ",")); versions != "" && got != want {
			t.Errorf("CrossesMajor(%s) = %v", versions, got)
		}
	}
}

// Two release lines have a fix each. The higher one would be a new major version
// for whoever uses the lower line.
func TestEachVersionHasItsOwnFix(t *testing.T) {
	t.Parallel()
	var findings []model.Finding
	for _, known := range [][2]string{
		{"15.1", "15.4"}, {"13.2", "13.5"}, {"13.2", "13.21"}, {"15.1", "15.13"}, {"15.1.0", "15.13"}, {"14.0", "15.13"}, {"15.1", "15.2"},
	} {
		findings = append(findings, model.Finding{
			Component:    model.Component{Kind: model.KindRuntime, Ecosystem: "postgresql", Name: "postgresql", Version: known[0], Path: "compose.yml"},
			FixedVersion: known[1],
		})
	}
	plan := Plan{Name: "postgresql", Findings: findings}
	want := []Step{{[]string{"13.2"}, "13.21"}, {[]string{"14.0", "15.1", "15.1.0"}, "15.13"}}
	if got := plan.Steps(); !reflect.DeepEqual(got, want) {
		t.Errorf("steps = %v, want %v", got, want)
	}
	if got := (Outcome{}).Version(plan); got != "13.21, 15.13" {
		t.Errorf("without an installed version: %q", got)
	}
}
