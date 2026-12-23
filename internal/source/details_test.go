package source

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"unicode/utf8"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/httpx"
	"github.com/yezz123/mendwire/internal/model"
)

func TestOSVDetails(t *testing.T) {
	t.Parallel()
	url := serve(t, map[string]string{
		"/v1/vulns/CVE-2026-1": `{"id":"CVE-2026-1","details":"Short."}`,
		"/v1/vulns/GHSA-1":     `{"id":"GHSA-1","details":"The long text."}`,
		"/v1/vulns/GHSA-2":     `{"id":"GHSA-2"}`,
		"/v1/vulns/CVE-2026-2": `{"id":"CVE-2026-2","details":"Only here."}`,
		"/v1/vulns/CVE-2026-4": `not JSON`,
	})
	feed := NewOSV(httpx.New("test"), url)
	for name, tt := range map[string]struct {
		advisory model.Advisory
		want     string
		fails    bool
	}{
		"the longest text first":  {model.Advisory{ID: "CVE-2026-1", Aliases: []string{"GHSA-1"}}, "The long text.", false},
		"an entry without a text": {model.Advisory{ID: "CVE-2026-2", Aliases: []string{"GHSA-2"}}, "Only here.", false},
		"an unknown advisory":     {model.Advisory{ID: "CVE-2026-3"}, "", false},
		"a broken answer":         {model.Advisory{ID: "CVE-2026-4"}, "", true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := feed.Details(context.Background(), tt.advisory)
			if got != tt.want || (err != nil) != tt.fails {
				t.Errorf("got %q, %v", got, err)
			}
		})
	}
}

// published is an advisory as a check reports it when only its repository has
// it.
func published(ghsa string) model.Advisory {
	return model.Advisory{
		ID: "CVE-2026-9", Aliases: []string{ghsa}, Summary: "One line",
		URL: "https://github.com/Acme/UI/security/advisories/" + ghsa, Sources: []string{"vendor"},
	}
}

// detailsOf returns the lookup that triage gets, and counts what GitHub is
// asked. GitHub answers with the given status.
func detailsOf(t *testing.T, osv map[string]string, status int, advisories string) (func(context.Context, model.Advisory) (string, error), *atomic.Int32) {
	t.Helper()
	asked := new(atomic.Int32)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		if r.URL.Path != "/repos/acme/ui/security-advisories" {
			t.Errorf("GitHub was asked for %s", r.URL.Path)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(advisories))
	}))
	t.Cleanup(server.Close)
	watch := []config.Watch{{Repository: "acme/ui", Ecosystem: model.EcosystemNPM, Packages: []string{"ui"}}}
	return Details([]Source{
		NewOSV(httpx.New("test"), serve(t, osv)),
		NewZeroWire(httpx.New("test"), "", ""), // has no texts
		NewVendor(github.New(httpx.New("test"), server.URL, ""), watch),
	}), asked
}

func TestDetailsFromTheRepository(t *testing.T) {
	t.Parallel()
	details, asked := detailsOf(t, map[string]string{
		"/v1/vulns/GHSA-1": `{"id":"GHSA-1","details":"The text in OSV."}`,
		"/v1/vulns/GHSA-2": `{"id":"GHSA-2"}`,
		"/v1/vulns/GHSA-4": `not JSON`,
	}, http.StatusOK, `[
		{"ghsa_id":"GHSA-1","description":"The repository's first text."},
		{"ghsa_id":"GHSA-2","description":"The repository's second text."},
		{"ghsa_id":"GHSA-3","description":"The repository's third text."},
		{"ghsa_id":"GHSA-4","description":"The repository's fourth text."},
		{"ghsa_id":"GHSA-5"}]`)

	// OSV comes first, and GitHub is not asked when OSV has the text.
	if got, err := details(context.Background(), published("GHSA-1")); got != "The text in OSV." || err != nil {
		t.Errorf("got %q, %v", got, err)
	}
	if asked.Load() != 0 {
		t.Error("GitHub was asked although OSV has the text")
	}

	elsewhere := published("GHSA-3")
	elsewhere.URL = "https://github.com/other/project/security/advisories/GHSA-3"
	database := published("GHSA-3")
	database.URL = "https://osv.dev/vulnerability/GHSA-3"
	for name, tt := range map[string]struct {
		advisory model.Advisory
		want     string
		fails    bool
	}{
		"OSV has no text":          {published("GHSA-2"), "The repository's second text.", false},
		"OSV does not know it":     {published("GHSA-3"), "The repository's third text.", false},
		"OSV fails":                {published("GHSA-4"), "The repository's fourth text.", false},
		"the repository has none":  {published("GHSA-5"), "", false},
		"not in the list":          {published("GHSA-6"), "", false},
		"a repository not watched": {elsewhere, "", false},
		"not a repository's link":  {database, "", false},
		"a link nobody can read":   {model.Advisory{ID: "GHSA-3", URL: "://"}, "", false},
		"OSV fails and no link":    {model.Advisory{ID: "GHSA-4"}, "", true},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := details(context.Background(), tt.advisory)
			if got != tt.want || (err != nil) != tt.fails {
				t.Errorf("got %q, %v", got, err)
			}
		})
	}
	if asked.Load() != 1 {
		t.Errorf("GitHub was asked %d times, want once for the repository", asked.Load())
	}
}

// Triage goes on with the summary when GitHub does not answer.
func TestDetailsWithoutGitHub(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		status int
		body   string
	}{
		"refused":         {http.StatusForbidden, `{"message":"Forbidden"}`},
		"gone":            {http.StatusNotFound, `{"message":"Not Found"}`},
		"a broken answer": {http.StatusOK, `not JSON`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			details, asked := detailsOf(t, nil, tt.status, tt.body)
			if got, err := details(context.Background(), published("GHSA-1")); got != "" || err == nil {
				t.Errorf("got %q, %v", got, err)
			}
			if asked.Load() == 0 {
				t.Error("GitHub was not asked")
			}
		})
	}
}

func TestDetailsFromTheRepositoryAreCut(t *testing.T) {
	t.Parallel()
	details, _ := detailsOf(t, nil, http.StatusOK, `[{"ghsa_id":"GHSA-1","description":"`+strings.Repeat("é", maxVendorDetails+500)+`"}]`)
	got, err := details(context.Background(), published("GHSA-1"))
	if err != nil {
		t.Fatal(err)
	}
	if count := utf8.RuneCountInString(got); count != maxVendorDetails || !utf8.ValidString(got) {
		t.Errorf("got %d characters, want %d whole ones", count, maxVendorDetails)
	}
}

func TestDetailsNeedASource(t *testing.T) {
	t.Parallel()
	if Details([]Source{NewZeroWire(httpx.New("test"), "", "")}) != nil {
		t.Error("a lookup was made without a source that has texts")
	}
}

// Set MENDWIRE_LIVE=1 to ask the real OSV and GitHub about an advisory that
// only its repository has published. GITHUB_TOKEN is used when it is set.
func TestDetailsLive(t *testing.T) {
	t.Parallel()
	if os.Getenv("MENDWIRE_LIVE") == "" {
		t.Skip("MENDWIRE_LIVE is not set")
	}
	client := httpx.New("mendwire-test")
	details := Details([]Source{NewOSV(client, ""), NewVendor(github.New(client, "", os.Getenv("GITHUB_TOKEN")), DefaultWatch)})
	got, err := details(context.Background(), model.Advisory{
		ID: "CVE-2026-155940", Aliases: []string{"GHSA-r9ph-x68w-rx5r"},
		URL: "https://github.com/Kludex/starlette/security/advisories/GHSA-r9ph-x68w-rx5r",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) < 200 {
		t.Errorf("got %q, want the full text", got)
	}
}
