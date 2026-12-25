package github

import (
	"net/http"
	"slices"
	"strings"
	"testing"
)

func TestLastCommit(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		branch string
		status int
		body   string
		query  string
		want   string
		fails  bool
	}{
		"the default branch": {status: http.StatusOK, body: `[{"sha":"c1"}]`, query: "per_page=1", want: "c1"},
		"another branch":     {branch: "release/2", status: http.StatusOK, body: `[{"sha":"c2"}]`, query: "per_page=1&sha=release%2F2", want: "c2"},
		"nothing":            {status: http.StatusOK, body: `[]`, query: "per_page=1", fails: true},
		"no such repository": {status: http.StatusNotFound, body: `{}`, query: "per_page=1", fails: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			client := serve(t, "", func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/repos/acme/web/commits" || r.URL.RawQuery != tt.query {
					t.Errorf("asked for %s", r.URL)
				}
				answer(tt.status, tt.body)(w, r)
			})
			if got, err := client.LastCommit(t.Context(), repository, tt.branch); got != tt.want || (err != nil) != tt.fails {
				t.Errorf("%q, %v", got, err)
			}
		})
	}
}

// Whoever asks must hear when GitHub does not name every file.
func TestFilesBetween(t *testing.T) {
	t.Parallel()
	many := `{"status":"ahead","files":[` + strings.TrimSuffix(strings.Repeat(`{"filename":"a"},`, maxCompared), ",") + `]}`
	for name, tt := range map[string]struct {
		status   int
		body     string
		want     []string
		complete bool
		fails    bool
	}{
		"a push":           {status: http.StatusOK, body: `{"status":"ahead","files":[{"filename":"go.sum"},{"filename":"b","previous_filename":"a"}]}`, want: []string{"go.sum", "b", "a"}, complete: true},
		"no change":        {status: http.StatusOK, body: `{"status":"identical"}`, complete: true},
		"a forced push":    {status: http.StatusOK, body: `{"status":"diverged","files":[{"filename":"go.sum"}]}`, want: []string{"go.sum"}},
		"a lost commit":    {status: http.StatusNotFound, body: `{}`},
		"too many files":   {status: http.StatusOK, body: many, want: slices.Repeat([]string{"a"}, maxCompared)},
		"GitHub is broken": {status: http.StatusForbidden, body: `{}`, fails: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			client := serve(t, "", func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/repos/acme/web/compare/c1...c2" {
					t.Errorf("asked for %s", r.URL)
				}
				answer(tt.status, tt.body)(w, r)
			})
			files, complete, err := client.FilesBetween(t.Context(), repository, "c1", "c2")
			if !slices.Equal(files, tt.want) || complete != tt.complete || (err != nil) != tt.fails {
				t.Errorf("%q, %v, %v", files, complete, err)
			}
		})
	}
}
