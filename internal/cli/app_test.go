package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/execx"
)

// testApp runs command lines and keeps what they print.
type testApp struct {
	*App

	t              *testing.T
	stdout, stderr bytes.Buffer
}

// localTools runs the programs of this computer, but never the real agent. That
// would send the test to a provider, and cost money.
type localTools struct{ execx.System }

func (l localTools) Run(ctx context.Context, command execx.Command) (string, error) {
	if command.Name == "claude" {
		return "", errors.New("this test needs a fake agent")
	}
	return l.System.Run(ctx, command)
}

// newApp returns an App whose services know one vulnerability, in left-pad 1.0.0.
func newApp(t *testing.T) *testApp {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/feed":
			_, _ = w.Write([]byte(`{"items":[{"url":"https://zw.test","title":"x","tags":[]}]}`))
		case "/kev":
			_, _ = w.Write([]byte(`{"vulnerabilities":[{"cveID":"CVE-2026-1","dateAdded":"2026-09-02"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	app := &testApp{t: t}
	app.App = &App{
		Stdout: &app.stdout, Stderr: &app.stderr, Getenv: environment(nil), Runner: localTools{},
		Endpoints: Endpoints{
			OSV: osv(t, flaw{id: "GHSA-1", alias: "CVE-2026-1", summary: "Pads the wrong side", ecosystem: "npm", name: "left-pad", version: "1.0.0", fixed: "1.0.1"}), ZeroWire: server.URL + "/feed", CVE: server.URL + "/cve/", GitHub: server.URL,
			KEV: server.URL + "/kev", EPSS: server.URL + "/epss",
		},
	}
	return app
}

// flaw is a vulnerability of high severity in one version of a package. Without
// fixed, there is no update against it.
type flaw struct{ id, alias, summary, ecosystem, name, version, fixed string }

// osv starts a service that answers like OSV.dev, and returns its address.
func osv(t *testing.T, flaws ...flaw) string {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/querybatch", func(w http.ResponseWriter, r *http.Request) {
		var asked struct {
			Queries []struct {
				Package struct{ Name string }
				Version string
			}
		}
		if err := json.NewDecoder(r.Body).Decode(&asked); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		type found struct {
			ID string `json:"id"`
		}
		type result struct {
			Vulns []found `json:"vulns,omitempty"`
		}
		answer := struct {
			Results []result `json:"results"`
		}{make([]result, len(asked.Queries))}
		for i, query := range asked.Queries {
			for _, flaw := range flaws {
				if flaw.name == query.Package.Name && flaw.version == query.Version {
					answer.Results[i].Vulns = append(answer.Results[i].Vulns, found{flaw.id})
				}
			}
		}
		_ = json.NewEncoder(w).Encode(answer)
	})
	mux.HandleFunc("GET /v1/vulns/{id}", func(w http.ResponseWriter, r *http.Request) {
		index := slices.IndexFunc(flaws, func(f flaw) bool { return f.id == r.PathValue("id") })
		if index < 0 {
			http.NotFound(w, r)
			return
		}
		known := flaws[index]
		events := `{"introduced":"0"}`
		if known.fixed != "" {
			events += `,{"fixed":"` + known.fixed + `"}`
		}
		fmt.Fprintf(w, `{"id":%q,"aliases":[%q],"summary":%q,"database_specific":{"severity":"HIGH"},
			"affected":[{"package":{"ecosystem":%q,"name":%q},"ranges":[{"type":"SEMVER","events":[%s]}]}]}`,
			known.id, known.alias, known.summary, known.ecosystem, known.name, events)
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return server.URL
}

// do runs a command line that has to end with the given exit code. It returns
// what the command printed.
func (a *testApp) do(want int, args ...string) string {
	a.t.Helper()
	a.stdout.Reset()
	a.stderr.Reset()
	got := a.Run(a.t.Context(), args)
	text := a.stdout.String() + a.stderr.String()
	if got != want {
		a.t.Fatalf("%v: exit %d, want %d\n%s", args, got, want, text)
	}
	return text
}

// environment is a Getenv that knows only these variables.
func environment(variables map[string]string) func(string) string {
	return func(name string) string { return variables[name] }
}

func contains(t *testing.T, text string, parts ...string) {
	t.Helper()
	for _, part := range parts {
		if !strings.Contains(text, part) {
			t.Errorf("no %q in:\n%s", part, text)
		}
	}
}

// project writes files into a new folder.
func project(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	writeFiles(t, dir, files)
	return dir
}

func writeFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, text := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// read returns the text of a file, or "" when there is none.
func read(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(data)
}

// settings writes a mendwire.yml into a new folder, and returns its path.
func settings(t *testing.T, text string) string {
	t.Helper()
	return filepath.Join(project(t, map[string]string{"mendwire.yml": text}), "mendwire.yml")
}

func lockfile(version string) string {
	return `{"lockfileVersion":3,"packages":{"node_modules/left-pad":{"version":"` + version + `"}}}`
}

// trivyReport has the vulnerability that the services know, and one more.
const trivyReport = `{"SchemaVersion":2,"Results":[{"Target":"package-lock.json","Class":"lang-pkgs","Type":"npm","Vulnerabilities":[
	{"VulnerabilityID":"CVE-2026-1","VendorIDs":["GHSA-1"],"PkgName":"left-pad","InstalledVersion":"1.0.0","FixedVersion":"1.0.1","Severity":"HIGH"},
	{"VulnerabilityID":"CVE-2026-2","PkgName":"right-pad","InstalledVersion":"2.0.0","Severity":"LOW"}]}]}`
