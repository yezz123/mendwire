package source

import (
	"context"
	"net/http"
	"slices"
	"testing"

	"github.com/yezz123/mendwire/internal/httpx"
	"github.com/yezz123/mendwire/internal/model"
)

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
