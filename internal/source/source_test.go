package source

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/httpx"
	"github.com/yezz123/mendwire/internal/model"
)

// serve answers each path with a fixed body, and anything else with 404.
func serve(t *testing.T, bodies map[string]string) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := bodies[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(server.Close)
	return server.URL
}

// The configuration refuses any other ecosystem in a watch entry.
func TestVendorKnowsEveryRegistry(t *testing.T) {
	t.Parallel()
	got, want := slices.Sorted(maps.Values(vendorEcosystems)), slices.Sorted(slices.Values(model.PackageEcosystems))
	if !slices.Equal(got, want) {
		t.Errorf("advisories can be about %q, and packages come from %q", got, want)
	}
}

func runtime(name, version string, floating bool) model.Component {
	return model.Component{
		Kind: model.KindRuntime, Ecosystem: model.EcosystemRuntime, Name: name, Version: version,
		Path: "Dockerfile", Line: 1, Floating: floating,
	}
}

func npm(name, version string) model.Component {
	return model.Component{Kind: model.KindPackage, Ecosystem: model.EcosystemNPM, Name: name, Version: version, Path: "package-lock.json"}
}

// describe renders matches as "component advisory severity fixed".
func describe(matches []Match) []string {
	var out []string
	for _, match := range matches {
		out = append(out, strings.Join([]string{
			match.Component.String(), match.Advisory.ID, match.Advisory.Severity.String(), match.Fixed,
		}, " "))
	}
	slices.Sort(out)
	return out
}

func expect(t *testing.T, got, want []string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

const zeroWireFeed = `{"items":[
	{"url":"https://zw.test/node","title":"Node.js 26 JSON.parse() memory corruption","tags":["Node.js","RCE"],"_zero_wire":{"cves":["CVE-2026-1"]}},
	{"url":"https://zw.test/brotli","title":"node2shell","tags":["Node.js"],"_zero_wire":{"cves":["CVE-2026-2"]}},
	{"url":"https://zw.test/wp","title":"WordPress 7.1.5: Template Part flaw","tags":["CMS","PHP"],"_zero_wire":{"cves":[]}},
	{"url":"https://zw.test/mail","title":"Attackers go after unpatched mail servers","tags":["PHP"],"_zero_wire":{"cves":["CVE-2026-2"]}},
	{"url":"https://zw.test/iis","title":"IIS","tags":["IIS"],"_zero_wire":{"cves":["CVE-2026-404"]}},
	{"url":"https://zw.test/java","title":"Java4Shell","tags":["Java"],"_zero_wire":{"cves":["CVE-2026-3"]}}]}`

func newZeroWire(t *testing.T) *ZeroWire {
	t.Helper()
	url := serve(t, map[string]string{
		"/feed": zeroWireFeed,
		"/cve/CVE-2026-1": `{"cveMetadata":{"cveId":"CVE-2026-1","state":"PUBLISHED"},"containers":{"cna":{"title":"RCE in Node.js",
			"affected":[{"product":"node","versions":[{"version":"26.0.0","lessThan":"26.15.1","status":"affected"}]}],
			"metrics":[{"format":"CVSS"},{"cvssV3_0":{"baseSeverity":"CRITICAL"}}]}}}`,
		"/cve/CVE-2026-2": `{"cveMetadata":{"cveId":"CVE-2026-2","state":"PUBLISHED"},"containers":{"cna":{
			"affected":[{"product":"Brotli","versions":[{"version":"1.1.0","lessThan":"1.1.1","status":"affected"}]}]}}}`,
		"/cve/CVE-2026-3": `{"cveMetadata":{"cveId":"CVE-2026-3","state":"PUBLISHED"},"containers":{"cna":{
			"affected":[{"product":"Oracle Java SE","versions":[{"version":"21.0.13","status":"affected"}]}]}}}`,
	})
	return NewZeroWire(httpx.New("test"), url+"/feed", url+"/cve/")
}

func TestZeroWireMatchesRuntimesByCVERecord(t *testing.T) {
	t.Parallel()
	result, err := newZeroWire(t).Find(context.Background(), []model.Component{
		runtime("node", "26.15.0", false), runtime("node", "26.15.1", false), runtime("java", "21.0.13", false),
	})
	if err != nil {
		t.Fatal(err)
	}
	expect(t, describe(result.Matches), []string{
		"java@21.0.13 CVE-2026-3 unknown ",
		"node@26.15.0 CVE-2026-1 critical 26.15.1",
	})
	if got := result.Matches[0].Advisory.Briefing; got == "" {
		t.Error("the match has no briefing")
	}
	if got := result.Briefings["CVE-2026-404"]; got != "https://zw.test/iis" {
		t.Errorf("briefing for an unrelated CVE = %q", got)
	}
}

func TestZeroWireNotices(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		component model.Component
		want      []string
	}{
		{"floating tag on the affected line", runtime("node", "26", true), []string{"Rebuild to pick up Node.js 26.15.1", "node2shell"}},
		{"floating tag on another line", runtime("node", "24", true), []string{"node2shell"}},
		{"no tag at all", runtime("node", "", true), []string{"Rebuild to pick up Node.js 26.15.1", "node2shell"}},
		{"only exact versions published", runtime("java", "21.0.5", false), []string{"Java4Shell"}},
		{"a WordPress flaw tagged PHP, and the verb go", runtime("php", "8.4.29", false), []string{"Attackers go after unpatched mail servers"}},
		{"a runtime Zero Wire has not covered", runtime("redis", "8.0.0", false), nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			result, err := newZeroWire(t).Find(context.Background(), []model.Component{tt.component})
			if err != nil {
				t.Fatal(err)
			}
			var titles []string
			for _, notice := range result.Notices {
				titles = append(titles, notice.Title)
			}
			slices.Sort(titles)
			expect(t, titles, tt.want)
			if len(result.Matches) != 0 {
				t.Errorf("unexpected matches %v", describe(result.Matches))
			}
		})
	}
}

func TestTitlesNameRuntimes(t *testing.T) {
	t.Parallel()
	for title, want := range map[string][]string{
		"Go net/http request smuggling":         {"go"},
		"Attackers go after mail servers":       nil,
		"php2shell: a flaw in php and in NGINX": {"nginx", "php"},
		"Java4Shell":                            nil,
	} {
		var got []string
		for name, runtime := range zeroWireRuntimes {
			if (zeroWireItem{Title: title}).names(runtime) {
				got = append(got, name)
			}
		}
		slices.Sort(got)
		expect(t, got, want)
	}
}

func TestZeroWireReportsFailures(t *testing.T) {
	t.Parallel()
	empty := serve(t, map[string]string{"/feed": `{"entries":[]}`})
	if _, err := NewZeroWire(httpx.New("test"), empty+"/feed", "").Find(context.Background(), nil); err == nil {
		t.Error("a feed in an unknown format was accepted")
	}
	missing := serve(t, map[string]string{"/feed": zeroWireFeed})
	source := NewZeroWire(httpx.New("test"), missing+"/feed", missing+"/cve/")
	if _, err := source.Find(context.Background(), []model.Component{runtime("node", "26.1.0", false)}); err == nil {
		t.Error("a missing CVE record was ignored")
	}
}

func TestZeroWireKeepsWhatItCouldRead(t *testing.T) {
	t.Parallel()
	url := serve(t, map[string]string{
		"/feed": `{"items":[
			{"title":"only a reserved ID","tags":["Node.js"],"_zero_wire":{"cves":["CVE-1"]}},
			{"title":"a reserved ID and a record","tags":["Node.js"],"_zero_wire":{"cves":["CVE-1","CVE-2"]}},
			{"title":"a record","tags":["Node.js"],"_zero_wire":{"cves":["CVE-3"]}}]}`,
		"/CVE-2": `{"cveMetadata":{"cveId":"CVE-2","state":"PUBLISHED"},"containers":{"cna":{"affected":[
			{"product":"node","versions":[{"version":"26.0.0","lessThan":"26.1.1","status":"affected"}]}]}}}`,
		"/CVE-3": `{"cveMetadata":{"cveId":"CVE-3","state":"PUBLISHED"},"containers":{"cna":{"affected":[
			{"product":"node","versions":[{"version":"26.0.0","lessThan":"26.1.2","status":"affected"}]}]}}}`,
	})
	result, err := NewZeroWire(httpx.New("test"), url+"/feed", url+"/").Find(t.Context(), []model.Component{runtime("node", "26.1.0", false)})
	if !httpx.HasStatus(err, http.StatusNotFound) {
		t.Errorf("a missing CVE record was ignored: %v", err)
	}
	expect(t, describe(result.Matches), []string{"node@26.1.0 CVE-2 unknown 26.1.1", "node@26.1.0 CVE-3 unknown 26.1.2"})
	if len(result.Notices) != 1 || result.Notices[0].Title != "only a reserved ID" {
		t.Errorf("a briefing without any record needs a look: %+v", result.Notices)
	}
}

// Requests end in any order, but a report must look the same on every run.
func TestNoticesKeepTheirOrder(t *testing.T) {
	t.Parallel()
	var items, titles, details []string
	var watch []config.Watch
	for i := range 8 {
		title := fmt.Sprintf("Flaw %d", i)
		titles = append(titles, title+" node@26.1.0", title+" php@8.4.1", title+" ruby@3.4.1")
		items = append(items, `{"title":"`+title+`","tags":["Node.js","PHP","Ruby"],"_zero_wire":{"cves":["CVE-1"]}}`)
		watch = append(watch, config.Watch{Repository: fmt.Sprintf("acme/moved-%d", i), Ecosystem: model.EcosystemNPM, Packages: []string{"ui"}})
		details = append(details, watch[i].Repository+" may have moved, so its own advisories were not read.")
	}
	url := serve(t, map[string]string{
		"/feed":  `{"items":[` + strings.Join(items, ",") + `]}`,
		"/CVE-1": `{"cveMetadata":{"cveId":"CVE-1","state":"PUBLISHED"}}`,
	})
	client := httpx.New("test")

	runtimes := []model.Component{runtime("ruby", "3.4.1", false), runtime("php", "8.4.1", false), runtime("node", "26.1.0", false)}
	zeroWire, err := NewZeroWire(client, url+"/feed", url+"/").Find(t.Context(), runtimes)
	if err != nil {
		t.Fatal(err)
	}
	vendor, err := NewVendor(github.New(client, url, ""), watch).Find(t.Context(), []model.Component{npm("ui", "1.0.0")})
	if err != nil {
		t.Fatal(err)
	}
	var gotTitles, gotDetails []string
	for _, notice := range zeroWire.Notices {
		gotTitles = append(gotTitles, notice.Title+" "+strings.Fields(notice.Detail)[1])
	}
	for _, notice := range vendor.Notices {
		gotDetails = append(gotDetails, notice.Detail)
	}
	expect(t, gotTitles, titles)
	expect(t, gotDetails, details)
}

func TestOSVFollowsPagesAndRatesAdvisories(t *testing.T) {
	t.Parallel()
	records := map[string]string{
		"GHSA-1": `{"id":"GHSA-1","summary":"First","aliases":["CVE-2026-1"],"database_specific":{"severity":"MODERATE"},
			"affected":[{"package":{"ecosystem":"npm","name":"next"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"15.5.9"},{"introduced":"16.0.0"},{"fixed":"16.0.9"}]}]}]}`,
		"GO-1":      `{"id":"GO-1","details":"Go flaw. More text.","aliases":["GHSA-1"],"affected":[{"package":{"ecosystem":"Go","name":"stdlib"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.27.2"}]}]}]}`,
		"DSA-1":     `{"id":"DSA-1","upstream":["CVE-2026-8","DEBIAN-CVE-2026-8","CVE-2026-9"]}`,
		"WITHDRAWN": `{"id":"WITHDRAWN","withdrawn":"2026-01-01T00:00:00Z"}`,
	}
	var batches atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if id, ok := strings.CutPrefix(r.URL.Path, "/v1/vulns/"); ok {
			if records[id] == "" {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write([]byte(records[id]))
			return
		}
		batches.Add(1)
		var body struct{ Queries []osvQuery }
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		var results []string
		for _, query := range body.Queries {
			switch {
			case query.Package.Name == "next" && query.PageToken == "":
				results = append(results, `{"vulns":[{"id":"GHSA-1"}],"next_page_token":"two"}`)
			case query.Package.Name == "next":
				results = append(results, `{"vulns":[{"id":"WITHDRAWN"}]}`)
			case query.Package == osvPackage{"Go", "stdlib"}:
				results = append(results, `{"vulns":[{"id":"GO-1"}]}`)
			case query.Package.Ecosystem == "Debian:13":
				results = append(results, `{"vulns":[{"id":"DSA-1"}]}`)
			default:
				results = append(results, `{}`)
			}
		}
		_, _ = w.Write([]byte(`{"results":[` + strings.Join(results, ",") + `]}`))
	}))
	t.Cleanup(server.Close)

	result, err := NewOSV(httpx.New("test"), server.URL).Find(context.Background(), []model.Component{
		npm("next", "16.0.1"), runtime("go", "1.27.1", false), runtime("node", "26", true), npm("safe", "1.0.0"),
		{Kind: model.KindOS, Ecosystem: "Debian:13", Name: "openssl", Version: "3.5.1-1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	expect(t, describe(result.Matches), []string{
		"go@1.27.1 GO-1 medium 1.27.2", // rated through its GHSA alias
		"next@16.0.1 GHSA-1 medium 16.0.9",
		"openssl@3.5.1-1 CVE-2026-8 unknown ",
		"openssl@3.5.1-1 CVE-2026-9 unknown ",
	})
	if got := batches.Load(); got != 2 {
		t.Errorf("sent %d batches, want 2", got)
	}
}

// Distributions put a security update behind the "+", or behind a letter.
func TestOSVNamesTheFixOfLinuxPackages(t *testing.T) {
	t.Parallel()
	url := serve(t, map[string]string{
		"/v1/querybatch": `{"results":[{"vulns":[{"id":"DEBIAN-CVE-1"}]},{"vulns":[{"id":"ALPINE-CVE-2"}]}]}`,
		"/v1/vulns/DEBIAN-CVE-1": `{"id":"DEBIAN-CVE-1","affected":[{"package":{"ecosystem":"Debian:12","name":"glibc"},
			"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.36-9+deb12u4"}]}]}]}`,
		"/v1/vulns/ALPINE-CVE-2": `{"id":"ALPINE-CVE-2","affected":[{"package":{"ecosystem":"Alpine:v3.16","name":"openssl"},
			"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"1.1.1-r0"},{"fixed":"1.1.1p-r0"}]}]}]}`,
	})
	result, err := NewOSV(httpx.New("test"), url).Find(t.Context(), []model.Component{
		{Kind: model.KindOS, Ecosystem: "Debian:12", Name: "glibc", Version: "2.36-9+deb12u3"},
		{Kind: model.KindOS, Ecosystem: "Alpine:v3.16", Name: "openssl", Version: "1.1.1o-r0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	expect(t, describe(result.Matches), []string{
		"glibc@2.36-9+deb12u3 DEBIAN-CVE-1 unknown 2.36-9+deb12u4", "openssl@1.1.1o-r0 ALPINE-CVE-2 unknown 1.1.1p-r0",
	})
}

func TestOSVKeepsWhatItCouldRead(t *testing.T) {
	t.Parallel()
	url := serve(t, map[string]string{
		"/v1/querybatch":   `{"results":[{"vulns":[{"id":"GHSA-1"},{"id":"GHSA-gone"}]},{"vulns":[{"id":"GHSA-lost"}]}]}`,
		"/v1/vulns/GHSA-1": `{"id":"GHSA-1","database_specific":{"severity":"HIGH"}}`,
	})
	result, err := NewOSV(httpx.New("test"), url).Find(t.Context(), []model.Component{npm("left-pad", "1.0.0"), npm("right-pad", "1.0.0")})
	expect(t, describe(result.Matches), []string{"left-pad@1.0.0 GHSA-1 high "})
	// The same record is named on every run.
	if err == nil || !strings.Contains(err.Error(), "GHSA-gone") {
		t.Errorf("error = %v", err)
	}
}

func TestOSVKeepsRecordsItCannotRate(t *testing.T) {
	t.Parallel()
	url := serve(t, map[string]string{
		"/v1/querybatch":   `{"results":[{"vulns":[{"id":"GO-1"}]}]}`,
		"/v1/vulns/GO-1":   `{"id":"GO-1","aliases":["GHSA-1"]}`,
		"/v1/vulns/GHSA-1": `<html>`,
	})
	result, err := NewOSV(httpx.New("test"), url).Find(t.Context(), []model.Component{runtime("go", "1.27.1", false)})
	expect(t, describe(result.Matches), []string{"go@1.27.1 GO-1 unknown "})
	if err == nil {
		t.Error("a rating that cannot be read was ignored")
	}
}

func TestOSVRejectsShortAnswers(t *testing.T) {
	t.Parallel()
	url := serve(t, map[string]string{"/v1/querybatch": `{"results":[]}`})
	if _, err := NewOSV(httpx.New("test"), url).Find(context.Background(), []model.Component{npm("a", "1")}); err == nil {
		t.Error("an answer that skips a package was accepted as clean")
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
