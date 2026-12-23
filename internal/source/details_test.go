package source

import (
	"context"
	"testing"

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
