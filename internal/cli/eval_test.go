package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/grade"
	"github.com/yezz123/mendwire/internal/model"
)

// watchedTools runs the programs of this computer, and remembers which ones
// were started.
type watchedTools struct {
	execx.System

	mu      sync.Mutex
	started []string
}

func (w *watchedTools) Run(ctx context.Context, command execx.Command) (string, error) {
	w.mu.Lock()
	w.started = append(w.started, command.Name)
	w.mu.Unlock()
	if command.Name == "claude" || command.Name == "mendwire-team" {
		return "", fmt.Errorf("eval questions must not start %s", command.Name)
	}
	return w.System.Run(ctx, command)
}

// gitProject makes a checkout with one commit, and returns its folder and commit.
func gitProject(t *testing.T, files map[string]string) (string, string) {
	t.Helper()
	dir := project(t, files)
	for _, args := range [][]string{
		{"init", "-q"},
		{"add", "."},
		{"-c", "user.name=t", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "x"},
	} {
		if out, err := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	head, err := exec.CommandContext(t.Context(), "git", "-C", dir, "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatal(err)
	}
	return dir, strings.TrimSpace(string(head))
}

func TestEvalQuestionsFreezesTheAdvisories(t *testing.T) {
	t.Parallel()
	var requests []string
	var mu sync.Mutex
	vulns := map[string]struct{ name, version, fixed string }{
		"GHSA-1": {"left-pad", "1.0.0", "1.0.1"}, "GHSA-3": {"left-pad", "1.0.0", ""}, "GHSA-2": {"dev-pad", "2.0.0", "2.0.1"},
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests = append(requests, r.Method+" "+r.URL.Path)
		mu.Unlock()
		switch {
		case r.URL.Path == "/v1/querybatch":
			var asked struct {
				Queries []struct {
					Package struct{ Name string }
					Version string
				}
			}
			_ = json.NewDecoder(r.Body).Decode(&asked)
			type found struct {
				ID string `json:"id"`
			}
			results := make([]map[string][]found, len(asked.Queries))
			for i, query := range asked.Queries {
				results[i] = map[string][]found{}
				for _, id := range []string{"GHSA-1", "GHSA-2", "GHSA-3"} {
					if v := vulns[id]; v.name == query.Package.Name && v.version == query.Version {
						results[i]["vulns"] = append(results[i]["vulns"], found{id})
					}
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
		case strings.HasPrefix(r.URL.Path, "/v1/vulns/"):
			id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
			v, ok := vulns[id]
			if !ok {
				http.NotFound(w, r)
				return
			}
			events := `{"introduced":"0"}`
			if v.fixed != "" {
				events += `,{"fixed":"` + v.fixed + `"}`
			}
			fmt.Fprintf(w, `{"id":%q,"summary":"Summary of %s","details":"Full text of %s.","database_specific":{"severity":"HIGH"},
				"affected":[{"package":{"ecosystem":"npm","name":%q},"ranges":[{"type":"SEMVER","events":[%s]}]}]}`, id, id, id, v.name, events)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	lock := `{"lockfileVersion":3,"packages":{
		"node_modules/left-pad":{"version":"1.0.0"},
		"node_modules/dev-pad":{"version":"2.0.0","dev":true}}}`
	dir, head := gitProject(t, map[string]string{"package-lock.json": lock, "index.js": "require('left-pad')\n"})
	config := settings(t, "version: 1\nsources: {osv: true, zero_wire: false, vendor: false, kev: false, epss: false}\nrepositories:\n  - name: acme/web\n    notes: web.md\n")
	writeFiles(t, filepath.Dir(config), map[string]string{"web.md": "Only our own staff can open this page."})

	tools := &watchedTools{}
	app := newApp(t)
	app.Runner = tools
	app.Endpoints = Endpoints{OSV: server.URL, GitHub: server.URL}
	output := filepath.Join(t.TempDir(), "web.json")
	app.do(ExitOK, "eval", "questions", dir, "--output", output, "--config", config, "--repository", "acme/web")

	info, err := os.Stat(output)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, want 0600", info.Mode().Perm())
	}
	data := read(t, output)
	for _, absent := range []string{`"label"`, `"visible"`, `"regions"`} {
		if strings.Contains(data, absent) {
			t.Errorf("the file has %s:\n%s", absent, data)
		}
	}
	root, err := os.OpenRoot(filepath.Dir(output))
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	file, err := grade.Load(root, filepath.Base(output))
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Validate(false); err != nil {
		t.Fatal(err)
	}
	if file.Commit != head || file.Notes != "Only our own staff can open this page." {
		t.Errorf("commit %q notes %q, want %q and the notes", file.Commit, file.Notes, head)
	}
	if len(file.Questions) != 2 {
		t.Fatalf("questions: %+v", file.Questions)
	}
	today := time.Now().UTC().Format(time.DateOnly)
	seen := map[string]grade.Question{}
	for _, q := range file.Questions {
		seen[q.Advisory.ID] = q
		if q.Group != "npm-left-pad" || !strings.HasPrefix(q.ID, "npm-left-pad-") || q.Pool != grade.PoolRandom || q.Fetched != today {
			t.Errorf("question %+v", q)
		}
		if q.Advisory.Summary == "" || q.Details != "Full text of "+q.Advisory.ID+"." {
			t.Errorf("%s: summary %q details %q", q.ID, q.Advisory.Summary, q.Details)
		}
		if q.Label != nil || q.Visible != nil || q.Regions != nil {
			t.Errorf("%s is labelled", q.ID)
		}
	}
	if seen["GHSA-1"].FixedVersion != "1.0.1" || seen["GHSA-3"].FixedVersion != "" || seen["GHSA-2"].ID != "" {
		t.Errorf("questions: %+v", file.Questions)
	}
	ids := []string{file.Questions[0].ID, file.Questions[1].ID}
	if ids[0] != "npm-left-pad-1" || ids[1] != "npm-left-pad-2" {
		t.Errorf("ids %v", ids)
	}

	app.do(ExitError, "eval", "questions", dir, "--output", output, "--config", config)
	if read(t, output) != data {
		t.Error("an existing output file was changed")
	}
	tools.mu.Lock()
	defer tools.mu.Unlock()
	for _, name := range tools.started {
		if name == "claude" || name == "mendwire-team" {
			t.Errorf("started %s", name)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	for _, request := range requests {
		if strings.Contains(request, "chat") || strings.Contains(request, "messages") {
			t.Errorf("a request that looks like a model: %s", request)
		}
	}
}

func TestEvalQuestionsWriteOnePackageInOneSpelling(t *testing.T) {
	t.Parallel()
	finding := func(name, version, advisory string) model.Finding {
		return model.Finding{
			Component: model.Component{Ecosystem: "PyPI", Name: name, Version: version},
			Advisory:  model.Advisory{ID: advisory, Summary: "A made-up weakness", Severity: model.SeverityHigh},
		}
	}
	questions, err := freezeQuestions(t.Context(), []model.Finding{
		finding("Alpha_Lib", "1.0.0", "ADV-1"), finding("alpha-lib", "2.0.0", "ADV-1"), finding("alpha.lib", "2.0.0", "ADV-2"), finding("beta-lib", "1.0.0", "ADV-1"),
	}, nil, "2026-12-24")
	if err != nil {
		t.Fatal(err)
	}
	if len(questions) != 3 {
		t.Fatalf("%d questions, want 3: %+v", len(questions), questions)
	}
	spelled := map[string][]string{}
	for _, q := range questions {
		spelled[q.Package+" in "+q.Group] = append(spelled[q.Package+" in "+q.Group], q.ID)
		if q.Advisory.ID == "ADV-1" && q.Package != "beta-lib" && !slices.Equal(q.Versions, []string{"1.0.0", "2.0.0"}) {
			t.Errorf("%s has the versions %v, want those of both spellings", q.ID, q.Versions)
		}
	}
	if len(spelled) != 2 {
		t.Errorf("the packages and groups are %v, want one for each package", spelled)
	}
	if err := (grade.File{Commit: strings.Repeat("a", 40), Questions: questions}).Validate(false); err != nil {
		t.Errorf("the command would refuse its own file: %v", err)
	}
}
