package source

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/yezz123/mendwire/internal/httpx"
	"github.com/yezz123/mendwire/internal/model"
)

func TestOSVReadsAllPagesOfAllBatches(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if id, ok := strings.CutPrefix(r.URL.Path, "/v1/vulns/"); ok {
			fmt.Fprintf(w, `{"id":%q,"database_specific":{"severity":"HIGH"}}`, id)
			return
		}
		var body struct{ Queries []osvQuery }
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		var results []string
		for _, query := range body.Queries {
			switch {
			case query.Package.Name != "last":
				results = append(results, `{}`)
			case query.PageToken == "":
				results = append(results, `{"vulns":[{"id":"GHSA-1"}],"next_page_token":"two"}`)
			case query.PageToken == "two":
				results = append(results, `{"vulns":[{"id":"GHSA-2"}]}`)
			}
		}
		_, _ = w.Write([]byte(`{"results":[` + strings.Join(results, ",") + `]}`))
	}))
	t.Cleanup(server.Close)

	var components []model.Component
	for i := range osvBatchSize {
		components = append(components, npm(fmt.Sprintf("package-%d", i), "1.0.0"))
	}
	result, err := NewOSV(httpx.New("test"), server.URL).Find(t.Context(), append(components, npm("last", "1.0.0")))
	if err != nil {
		t.Fatal(err)
	}
	expect(t, describe(result.Matches), []string{"last@1.0.0 GHSA-1 high ", "last@1.0.0 GHSA-2 high "})
}

func TestOSVRejectsEndlessPages(t *testing.T) {
	t.Parallel()
	url := serve(t, map[string]string{"/v1/querybatch": `{"results":[{"next_page_token":"more"}]}`})
	if _, err := NewOSV(httpx.New("test"), url).Find(t.Context(), []model.Component{npm("a", "1")}); err == nil {
		t.Error("pages without an end were accepted as an answer")
	}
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
