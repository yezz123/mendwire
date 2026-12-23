package source

import (
	"cmp"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/httpx"
	"github.com/yezz123/mendwire/internal/model"
)

// verdict says in a few words what the source answers about one component. A
// notice to compare versions has the title "by hand" here.
func verdict(t *testing.T, source *ZeroWire, component model.Component) string {
	t.Helper()
	result, err := source.Find(t.Context(), []model.Component{component})
	if err != nil {
		t.Fatal(err)
	}
	var said []string
	for _, match := range result.Matches {
		said = append(said, "affected, "+cmp.Or(match.Fixed, "no fix"))
	}
	for _, notice := range result.Notices {
		said = append(said, notice.Title)
	}
	return cmp.Or(strings.Join(said, " and "), "safe")
}

// The version entries have the forms of public records.
func TestZeroWireReadsVersionsOfCVERecords(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, runtime, affected string
		versions                map[string]string // what is said about an installed version
	}{
		{
			"Node.js ends old lines with a star, as in CVE-2025-23083", "node",
			`{"vendor":"NodeJS","product":"Node","defaultStatus":"unaffected","versions":[
				{"version":"17.0","status":"affected","lessThan":"17.*"},
				{"version":"19.0","status":"affected","lessThanOrEqual":"19.*"},
				{"version":"20.0","status":"affected","lessThan":"20.18.2"},
				{"version":"21.0","status":"affected","lessThan":"21.*"},
				{"version":"22.0","status":"affected","lessThan":"22.13.1"}]}`,
			map[string]string{
				"16.20.2": "safe", "17.0.0": "affected, no fix", "17.9.1": "affected, no fix", "18.20.0": "safe", "19.5.0": "affected, no fix",
				"20.18.1": "affected, 20.18.2", "20.18.2": "safe", "21.7.3": "affected, no fix", "22.13.0": "affected, 22.13.1", "24.0.0": "safe",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			url := serve(t, map[string]string{
				"/feed":  `{"items":[{"title":"by hand","tags":["Node.js"],"_zero_wire":{"cves":["CVE-1"]}}]}`,
				"/CVE-1": `{"cveMetadata":{"cveId":"CVE-1","state":"PUBLISHED"},"containers":{"cna":{"affected":[` + tt.affected + `]}}}`,
			})
			source := NewZeroWire(httpx.New("test"), url+"/feed", url+"/")
			for value, want := range tt.versions {
				if got := verdict(t, source, runtime(tt.runtime, value, false)); got != want {
					t.Errorf("%s@%s: %s, want %s", tt.runtime, value, got, want)
				}
			}
		})
	}
}
