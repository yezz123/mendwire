package source

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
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
