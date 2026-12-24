package source

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/model"
)

const trivyReport = `{"SchemaVersion":2,"Results":[
 {"Target":"uv.lock","Class":"lang-pkgs","Type":"uv","Vulnerabilities":[
  {"VulnerabilityID":"CVE-2026-48710","VendorIDs":["GHSA-86qp-5c8j-p5mr","","DSA-6001-1"],"PkgName":"Starlette","InstalledVersion":"0.49.3",
   "FixedVersion":"0.40.0, 1.0.1, 0.50.2","Title":"Starlette smuggling","PrimaryURL":"https://avd.test/1","Severity":"MEDIUM",
   "PublishedDate":"2026-08-20T10:00:00.5Z"},
  {"VulnerabilityID":"CVE-2026-2","PkgName":"zope_interface","InstalledVersion":"7.0","Severity":"HIGH"}]},
 {"Target":"other/uv.lock","Class":"lang-pkgs","Type":"uv","Vulnerabilities":[
  {"VulnerabilityID":"CVE-2026-3","PkgName":"idna","InstalledVersion":"3.10","Severity":"LOW"}]},
 {"Target":"go.mod","Class":"lang-pkgs","Type":"gomod","Vulnerabilities":[
  {"VulnerabilityID":"CVE-2023-45288","PkgName":"golang.org/x/net","InstalledVersion":"v0.17.0","FixedVersion":"0.23.0","Severity":"MEDIUM"}]},
 {"Target":"usr/local/go/bin/go","Class":"lang-pkgs","Type":"gobinary","Vulnerabilities":[
  {"VulnerabilityID":"CVE-2026-6","PkgName":"stdlib","InstalledVersion":"v1.27.1","FixedVersion":"1.26.9, 1.27.2","Severity":"HIGH"}]},
 {"Target":"pom.xml","Class":"lang-pkgs","Type":"pom","Vulnerabilities":[
  {"VulnerabilityID":"CVE-2026-4","PkgName":"org.example:lib","InstalledVersion":"1.0","Severity":"CRITICAL","Locations":[{"StartLine":12}]}]},
 {"Target":"app (alpine 3.23.1)","Class":"os-pkgs","Type":"alpine","Vulnerabilities":[
  {"VulnerabilityID":"CVE-2026-5","PkgName":"openssl","InstalledVersion":"3.5.1-r0","FixedVersion":"3.5.2-r0","Severity":"HIGH"},
  {"VulnerabilityID":"","PkgName":"musl","InstalledVersion":"1.2.5-r0"}]}]}`

func pypi(name, version, path string) model.Component {
	return model.Component{Kind: model.KindPackage, Ecosystem: model.EcosystemPyPI, Name: name, Version: version, Path: path}
}

func TestTrivyAttachesEntriesToTheInventory(t *testing.T) {
	t.Parallel()
	trivy, err := NewTrivy([]byte(trivyReport))
	if err != nil {
		t.Fatal(err)
	}
	openssl := model.Component{Kind: model.KindOS, Ecosystem: "Alpine:v3.23", Name: "openssl", Version: "3.5.1-r0", Path: "lib/apk/db/installed"}
	components := []model.Component{
		pypi("starlette", "0.49.3", "examples/uv.lock"),
		pypi("starlette", "0.49.3", "uv.lock"),
		pypi("zope-interface", "7.0", "requirements.txt"),
		pypi("idna", "3.10", "uv.lock"),
		pypi("idna", "3.10", "examples/uv.lock"),
		openssl,
		{Kind: model.KindPackage, Ecosystem: model.EcosystemGo, Name: "golang.org/x/net", Version: "0.17.0", Path: "go.mod", Line: 5},
		{Kind: model.KindRuntime, Ecosystem: model.EcosystemRuntime, Name: "go", Version: "1.27.1", Path: "usr/local/go/bin/go"},
		{Kind: model.KindPackage, Ecosystem: model.EcosystemNPM, Name: "zope-interface", Version: "7.0", Path: "package-lock.json"},
	}
	result, err := trivy.Find(t.Context(), components)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Match{}
	for _, match := range result.Matches {
		got[match.Advisory.ID] = match
	}
	if len(result.Matches) != 7 {
		t.Errorf("got %d matches, want 7 (an entry without an ID is skipped)", len(result.Matches))
	}
	if goModule := got["CVE-2023-45288"]; goModule.Component != components[6] || goModule.Fixed != "0.23.0" {
		t.Errorf("the v of a Go module must not keep it from its component: %+v", goModule)
	}
	if library := got["CVE-2026-6"]; library.Component != components[7] || library.Fixed != "1.27.2" {
		t.Errorf("Go's standard library must join the runtime: %+v", library)
	}

	starlette := got["CVE-2026-48710"]
	if starlette.Component != components[1] {
		t.Errorf("the entry must join the component in the same file: %+v", starlette.Component)
	}
	if starlette.Fixed != "0.50.2" || starlette.Advisory.Severity != model.SeverityMedium ||
		!slices.Equal(starlette.Advisory.Aliases, []string{"GHSA-86qp-5c8j-p5mr"}) || !slices.Equal(starlette.Advisory.Sources, []string{"trivy"}) ||
		!starlette.Advisory.Published.Equal(time.Date(2026, 8, 20, 10, 0, 0, 5e8, time.UTC)) {
		t.Errorf("starlette = %+v", starlette)
	}
	if got["CVE-2026-2"].Component != components[2] {
		t.Errorf("the only zope-interface 7.0, in another file, must be used: %+v", got["CVE-2026-2"].Component)
	}
	if idna := got["CVE-2026-3"].Component; idna != pypi("idna", "3.10", "other/uv.lock") {
		t.Errorf("an entry that two components could own must keep its own: %+v", idna)
	}
	if java := got["CVE-2026-4"].Component; java.Ecosystem != "pom" || java.Path != "pom.xml" || java.Line != 12 {
		t.Errorf("a type Mendwire does not read must still be reported: %+v", java)
	}
	if os := got["CVE-2026-5"]; os.Component != openssl || os.Fixed != "3.5.2-r0" {
		t.Errorf("an operating system package must join by name and version: %+v", os)
	}
}

func TestTrivyRejectsOtherReports(t *testing.T) {
	t.Parallel()
	for _, report := range []string{`{"SchemaVersion":1,"Results":[]}`, `{"Results":[]}`, `[`} {
		if _, err := NewTrivy([]byte(report)); err == nil {
			t.Errorf("%s was accepted", report)
		}
	}
}

func TestNearestFix(t *testing.T) {
	t.Parallel()
	tests := []struct {
		kind                   model.Kind
		fixed, installed, want string
	}{
		{model.KindPackage, "0.40.0, 1.0.1, 0.50.2", "0.49.3", "0.50.2"},
		{model.KindPackage, "", "1.0", ""},
		{model.KindPackage, " , 2.0", "1.0", "2.0"},
		{model.KindPackage, "1.0, 1.0.1", "0.9", "1.0"},
		{model.KindPackage, "v0.23.0", "0.17.0", "0.23.0"},
		{model.KindOS, "2.36.1-8+deb12u1", "2.36.1-8", "2.36.1-8+deb12u1"},
		{model.KindOS, "2.36-9+deb12u10, 2.36-9+deb12u4", "2.36-9+deb12u3", "2.36-9+deb12u4"},
		// The advisories about gems have signs: CVE-2020-8184 and CVE-2022-21831.
		{model.KindPackage, "~> 2.1.4, >= 2.2.3", "2.1.0", "2.1.4"},
		{model.KindPackage, "~> 2.1.4, >= 2.2.3", "2.2.2", "2.2.3"},
		{model.KindPackage, "~> 6.0.4, >= 6.0.4.7, ~> 6.1.4, >= 6.1.4.7, >= 7.0.2.3", "6.1.3", "6.1.4.7"},
		// Trivy says these are affected; a fix it names is never dropped.
		{model.KindPackage, "1.0.1, 0.9", "1.0.1", "1.0.1"},
	}
	for _, tt := range tests {
		if got := nearestFix(model.Component{Kind: tt.kind, Ecosystem: "debian", Version: tt.installed}, tt.fixed); got != tt.want {
			t.Errorf("nearestFix(%q, %q) = %q, want %q", tt.fixed, tt.installed, got, tt.want)
		}
	}
}

func TestHTTPSURL(t *testing.T) {
	t.Parallel()
	for value, want := range map[string]string{
		"https://avd.aquasec.com/nvd/cve-2026-1": "https://avd.aquasec.com/nvd/cve-2026-1",
		"javascript:alert(1)":                    "",
		"http://avd.test/1":                      "",
		"https://user:secret@avd.test/1":         "",
		"//avd.test/1":                           "",
	} {
		if got := httpsURL(value); got != want {
			t.Errorf("httpsURL(%q) = %q, want %q", value, got, want)
		}
	}
}

func FuzzTrivy(f *testing.F) {
	f.Add([]byte(trivyReport))
	f.Fuzz(func(t *testing.T, data []byte) {
		trivy, err := NewTrivy(data)
		if err != nil {
			return
		}
		_, _ = trivy.Find(t.Context(), []model.Component{pypi("starlette", "0.49.3", "uv.lock")})
	})
}

func TestTrivyAfterAChange(t *testing.T) {
	t.Parallel()
	report := `{"SchemaVersion":2,"Results":[{"Target":"package-lock.json","Class":"lang-pkgs","Type":"npm","Vulnerabilities":[
		{"VulnerabilityID":"CVE-1","PkgName":"ui","InstalledVersion":"1.0.0"}]},
		{"Target":"docs/pom.xml","Class":"lang-pkgs","Type":"pom","Vulnerabilities":[{"VulnerabilityID":"CVE-2","PkgName":"a:b","InstalledVersion":"1.0"}]}]}`
	trivy, err := NewTrivy([]byte(report))
	if err != nil {
		t.Fatal(err)
	}
	at := func(version string) []model.Component {
		return []model.Component{{Kind: model.KindPackage, Ecosystem: "npm", Name: "ui", Version: version, Path: "package-lock.json"}}
	}
	for _, tt := range []struct {
		name       string
		trivy      *Trivy
		components []model.Component
		want       string
	}{
		{"before", trivy, at("1.0.0"), "CVE-1 CVE-2"},
		{"not updated", trivy.After(at("1.0.0")), at("1.0.0"), "CVE-1 CVE-2"},
		{"updated", trivy.After(at("1.0.0")), at("2.0.0"), "CVE-2"},
		{"without docs", trivy.Without(func(path string) bool { return strings.HasPrefix(path, "docs/") }), at("1.0.0"), "CVE-1"},
	} {
		result, err := tt.trivy.Find(context.Background(), tt.components)
		var ids []string
		for _, match := range result.Matches {
			ids = append(ids, match.Advisory.ID)
		}
		if err != nil || strings.Join(ids, " ") != tt.want {
			t.Errorf("%s: %v, %v", tt.name, ids, err)
		}
	}
}

func TestTrivyAboutAnotherVersion(t *testing.T) {
	t.Parallel()
	trivy, err := NewTrivy([]byte(`{"SchemaVersion":2,"Results":[
		{"Target":"uv.lock","Class":"lang-pkgs","Type":"uv","Vulnerabilities":[
			{"VulnerabilityID":"CVE-1","PkgName":"Foo_Bar","InstalledVersion":"1.0"},
			{"VulnerabilityID":"CVE-2","PkgName":"other","InstalledVersion":"1.0"}]},
		{"Target":"pom.xml","Class":"lang-pkgs","Type":"pom","Vulnerabilities":[{"VulnerabilityID":"CVE-3","PkgName":"org.x:y","InstalledVersion":"1.0"}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	ids := func(report *Trivy, components ...model.Component) string {
		t.Helper()
		result, err := report.Find(t.Context(), components)
		if err != nil {
			t.Fatal(err)
		}
		var all []string
		for _, match := range result.Matches {
			all = append(all, match.Advisory.ID)
		}
		return strings.Join(all, " ")
	}
	same := model.Component{Kind: model.KindPackage, Ecosystem: model.EcosystemPyPI, Name: "foo-bar", Version: "1.0", Path: "uv.lock"}
	newer := model.Component{Kind: model.KindPackage, Ecosystem: model.EcosystemPyPI, Name: "other", Version: "1.1", Path: "uv.lock"}
	if got := ids(trivy.About([]model.Component{same, newer}), same, newer); got != "CVE-1" {
		t.Errorf("about the other version: %q", got)
	}
	left, right := same, same // where they were before two projects moved
	left.Path, right.Path = "a/uv.lock", "b/uv.lock"
	if got := ids(trivy.About([]model.Component{left, right})); got != "CVE-1" {
		t.Errorf("about the version with other folders: %q", got)
	}
	if got := ids(trivy, same); got != "CVE-1 CVE-2 CVE-3" {
		t.Errorf("the report itself has changed: %q", got)
	}
}
