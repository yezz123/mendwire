package source

import (
	"context"
	"maps"
	"slices"
	"testing"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/httpx"
	"github.com/yezz123/mendwire/internal/model"
)

// The configuration refuses any other ecosystem in a watch entry.
func TestVendorKnowsEveryRegistry(t *testing.T) {
	t.Parallel()
	got, want := slices.Sorted(maps.Values(vendorEcosystems)), slices.Sorted(slices.Values(model.PackageEcosystems))
	if !slices.Equal(got, want) {
		t.Errorf("advisories can be about %q, and packages come from %q", got, want)
	}
}

func TestVendorFindsPythonPackagesByAnySpelling(t *testing.T) {
	t.Parallel()
	url := serve(t, map[string]string{"/repos/acme/ui/security-advisories": `[
		{"ghsa_id":"GHSA-1","severity":"high","summary":"Listed","vulnerabilities":[
			{"package":{"ecosystem":"pip","name":"Acme_UI"},"vulnerable_version_range":"<1.0.2","patched_versions":"1.0.2"}]}]`})
	watch := []config.Watch{{Repository: "acme/ui", Ecosystem: model.EcosystemPyPI, Packages: []string{"acme_ui"}}}
	component := model.Component{Kind: model.KindPackage, Ecosystem: model.EcosystemPyPI, Name: "acme-ui", Version: "1.0.1"}
	result, err := NewVendor(github.New(httpx.New("test"), url, ""), watch).Find(context.Background(), []model.Component{component})
	if err != nil {
		t.Fatal(err)
	}
	expect(t, describe(result.Matches), []string{"acme-ui@1.0.1 GHSA-1 high 1.0.2"})
}

func TestVendorAdvisories(t *testing.T) {
	t.Parallel()
	url := serve(t, map[string]string{"/repos/acme/ui/security-advisories": `[
		{"ghsa_id":"GHSA-1","cve_id":"CVE-2026-1","severity":"high","summary":"Listed","vulnerabilities":[
			{"package":{"ecosystem":"npm","name":"ui"},"vulnerable_version_range":"1.0.0, 1.0.1","patched_versions":"1.0.2"}]},
		{"ghsa_id":"GHSA-2","severity":"low","summary":"Open range","vulnerabilities":[
			{"package":{"ecosystem":"npm","name":"ui"},"vulnerable_version_range":">=1.0.0","patched_versions":">=1.0.1"}]},
		{"ghsa_id":"GHSA-3","summary":"Unreadable","vulnerabilities":[
			{"package":{"ecosystem":"npm","name":"ui"},"vulnerable_version_range":"all of them","patched_versions":""}]},
		{"ghsa_id":"GHSA-4","summary":"Another ecosystem","vulnerabilities":[
			{"package":{"ecosystem":"pip","name":"ui"},"vulnerable_version_range":"<9"}]},
		{"ghsa_id":"GHSA-5","severity":"high","summary":"Fixed for the old line only","vulnerabilities":[
			{"package":{"ecosystem":"npm","name":"ui"},"vulnerable_version_range":"<0.9.5 || >=1.0.0","patched_versions":"0.9.5"}]},
		{"ghsa_id":"GHSA-6","severity":"high","summary":"A release line, fixed in the installed version","vulnerabilities":[
			{"package":{"ecosystem":"npm","name":"ui"},"vulnerable_version_range":"1.x","patched_versions":"1.0.1"}]},
		{"ghsa_id":"GHSA-7","severity":"high","summary":"A release line without a fix","vulnerabilities":[
			{"package":{"ecosystem":"npm","name":"ui"},"vulnerable_version_range":"1.x","patched_versions":""}]},
		{"ghsa_id":"GHSA-8","severity":"high","summary":"A release line with an unreadable fix","vulnerabilities":[
			{"package":{"ecosystem":"npm","name":"ui"},"vulnerable_version_range":"1.x","patched_versions":"None"}]},
		{"ghsa_id":"GHSA-9","severity":"high","summary":"No end and an unreadable fix","vulnerabilities":[
			{"package":{"ecosystem":"npm","name":"ui"},"vulnerable_version_range":">=1.0.0","patched_versions":"None"}]},
		{"ghsa_id":"GHSA-10","severity":"high","summary":"One of two ranges is readable","vulnerabilities":[
			{"package":{"ecosystem":"npm","name":"ui"},"vulnerable_version_range":">= 1.0.0, < 1.0.2 || >= 0.9.0, < 0.9.0","patched_versions":"1.0.2"}]}]`})
	watch := []config.Watch{
		{Repository: "acme/ui", Ecosystem: model.EcosystemNPM, Packages: []string{"ui"}},
		{Repository: "acme/moved", Ecosystem: model.EcosystemNPM, Packages: []string{"ui"}},
		{Repository: "acme/unused", Ecosystem: model.EcosystemNPM, Packages: []string{"other"}},
	}
	result, err := NewVendor(github.New(httpx.New("test"), url, ""), watch).Find(context.Background(), []model.Component{npm("ui", "1.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	expect(t, describe(result.Matches), []string{
		"ui@1.0.1 GHSA-1 high 1.0.2", "ui@1.0.1 GHSA-10 high 1.0.2", "ui@1.0.1 GHSA-5 high ", "ui@1.0.1 GHSA-7 high ", "ui@1.0.1 GHSA-8 high ",
	})
	var titles []string
	for _, notice := range result.Notices {
		titles = append(titles, notice.Title)
	}
	slices.Sort(titles)
	expect(t, titles, []string{"A watched repository was not found", "No end and an unreadable fix", "One of two ranges is readable", "Unreadable"})
}
