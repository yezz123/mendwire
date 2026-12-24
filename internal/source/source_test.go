package source

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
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
