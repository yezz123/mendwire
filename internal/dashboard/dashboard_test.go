package dashboard

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/access"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/githubtest"
	"github.com/yezz123/mendwire/internal/journal"
	"github.com/yezz123/mendwire/internal/llm"
	"github.com/yezz123/mendwire/internal/model"
)

// site is a dashboard that runs, and a browser for it.
type site struct {
	t       *testing.T
	hub     *githubtest.Server
	source  *Source
	server  *httptest.Server
	first   string
	browser *http.Client
	folder  string
	asked   int // how often it looked at the access
}

func newSite(t *testing.T) *site {
	t.Helper()
	app := t.TempDir()
	for name, text := range map[string]string{
		"mendwire.json": `{"protocol":2}`, "index.html": `<p>Hello</p><script src="/a.js"></script><script>start()</script>`,
		"usage/index.html": "usage", "404.html": "nothing here", "_next/static/a.js": "start",
	} {
		path := filepath.Join(app, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(app), "outside.txt"), []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	return serve(t, app)
}

// serve starts a dashboard with the page in a folder.
func serve(t *testing.T, app string) *site {
	t.Helper()
	s := &site{t: t, hub: githubtest.New(t), folder: t.TempDir()}
	cfg := config.Default()
	cfg.Repositories = []config.Repository{{Name: "acme/web"}}
	cfg.Tracker.Repository = "acme/security"
	s.server = httptest.NewUnstartedServer(nil)
	dashboard := &Server{App: app, Version: "test", Source: &Source{
		Reader: &journal.Reader{Folder: s.folder}, Config: cfg,
		Access: func(context.Context) []access.Item {
			s.asked++
			return []access.Item{{Group: access.Programs, Name: "docker", State: access.Missing, Text: "not installed"}}
		},
		Keys: func() *access.Keys {
			return &access.Keys{
				Getenv: func(name string) string { return map[string]string{access.ReadVariable: githubtest.Token}[name] },
				Runner: execx.System{}, GitHub: func(string) *github.Client { return s.hub.Client() },
			}
		},
	}}
	handler, first, err := dashboard.Start(s.server.Listener.Addr())
	if err != nil {
		t.Fatal(err)
	}
	s.first, s.source, s.server.Config.Handler = first, dashboard.Source, handler
	s.server.Start()
	t.Cleanup(s.server.Close)
	jar, _ := cookiejar.New(nil)
	s.browser = &http.Client{Jar: jar}
	return s
}

// reply is what the tests need of an answer, after its body was read.
type reply struct {
	StatusCode int
	Header     http.Header
	URL        string // after a redirect
}

func (s *site) do(method, path string, change func(*http.Request)) (reply, string) {
	s.t.Helper()
	request, err := http.NewRequestWithContext(s.t.Context(), method, s.server.URL+path, nil)
	if err != nil {
		s.t.Fatal(err)
	}
	if change != nil {
		change(request)
	}
	answer, err := s.browser.Do(request)
	if err != nil {
		s.t.Fatal(err)
	}
	defer answer.Body.Close()
	body, err := io.ReadAll(answer.Body)
	if err != nil {
		s.t.Fatal(err)
	}
	return reply{answer.StatusCode, answer.Header, answer.Request.URL.String()}, string(body)
}

func (s *site) get(path string) (reply, string) {
	s.t.Helper()
	return s.do(http.MethodGet, path, nil)
}

// load reads an answer of the API.
func load[T any](s *site, path string) T {
	s.t.Helper()
	answer, body := s.get(path)
	var value T
	if err := json.Unmarshal([]byte(body), &value); err != nil || answer.StatusCode != http.StatusOK {
		s.t.Fatalf("%s: %d, %v\n%s", path, answer.StatusCode, err, body)
	}
	return value
}

func TestOnlyThePersonWithTheKeyGetsIn(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	for _, path := range []string{"/", "/usage/", "/api/activity", "/api/logs", "/api/access", "/api/github", "/api/blockers", "/open", "/open?key=guess", "/app/new"} {
		if answer, body := s.get(path); answer.StatusCode != http.StatusUnauthorized || strings.Contains(body, "Hello") {
			t.Errorf("%s: %d\n%s", path, answer.StatusCode, body)
		}
	}
	if answer, body := s.get(s.first); answer.StatusCode != http.StatusOK || !strings.Contains(body, "Hello") || strings.Contains(answer.URL, "key") {
		t.Errorf("%s: %d\n%s", answer.URL, answer.StatusCode, body)
	}
	address, _ := url.Parse(s.server.URL)
	if cookies := s.browser.Jar.Cookies(address); len(cookies) != 1 {
		t.Errorf("cookies %v", cookies)
	}
	// With the cookie, a website that points its name here still gets nothing, and
	// nobody can send anything.
	if answer, _ := s.do(http.MethodGet, "/api/activity", func(r *http.Request) { r.Host = "evil.test" }); answer.StatusCode != http.StatusMisdirectedRequest {
		t.Errorf("another name: %d", answer.StatusCode)
	}
	if answer, _ := s.do(http.MethodPost, "/api/activity", nil); answer.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("a change: %d", answer.StatusCode)
	}
	if answer, page := s.get("/app/new"); answer.StatusCode != http.StatusOK || !strings.Contains(page, "Continue on GitHub") {
		t.Errorf("the page for an app: %d", answer.StatusCode)
	}
}

// A person steers the agents only in the terminal where they work. No page in a
// browser can do it, not even the one with the key.
func TestNoPageCanSteerAnything(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	s.get(s.first)
	for _, path := range []string{"/", "/open", "/api/activity", "/api/runs/1", "/api/logs", "/api/access", "/api/github", "/api/blockers", "/api/jobs/1/approve", "/api/jobs/1/stop", "/app/new"} {
		for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions, http.MethodConnect, "APPROVE"} {
			if answer, _ := s.do(method, path, nil); answer.StatusCode != http.StatusMethodNotAllowed {
				t.Errorf("%s %s: %d", method, path, answer.StatusCode)
			}
		}
	}
}

func TestThePage(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	s.get(s.first)
	answer, _ := s.get("/")
	// The hash of start(), and nothing else that is inline.
	policy := answer.Header.Get("Content-Security-Policy")
	if strings.Count(policy, "sha256-") != 1 || strings.Contains(policy, "script-src 'self' 'unsafe-inline'") || !strings.Contains(policy, "default-src 'none'") {
		t.Errorf("policy %s", policy)
	}
	for path, want := range map[string]struct {
		status int
		text   string
	}{
		"/usage/": {http.StatusOK, "usage"}, "/usage": {http.StatusOK, "usage"}, "/_next/static/a.js": {http.StatusOK, "start"},
		"/missing": {http.StatusNotFound, "nothing here"}, "/%2e%2e/outside.txt": {http.StatusNotFound, "nothing here"}, "/..%2foutside.txt": {http.StatusNotFound, "nothing here"},
	} {
		if answer, body := s.get(path); answer.StatusCode != want.status || body != want.text {
			t.Errorf("%s: %d %q", path, answer.StatusCode, body)
		}
	}
}

// `make test-dashboard` builds the page and names its folder. It also runs this for a
// program that holds the page, as in a release.
func TestTheBuiltPage(t *testing.T) {
	t.Parallel()
	app := os.Getenv("MENDWIRE_BUILT_DASHBOARD")
	if app == "" && !BuiltIn() {
		t.Skip("run make test-dashboard")
	}
	s := serve(t, app)
	s.get(s.first)
	files := regexp.MustCompile(`(?:src|href)="(/_next/[^"]+|/icon[^"]+)"`)
	for _, path := range []string{"/", "/blockers/", "/triage/", "/pulls/", "/runs/", "/agents/", "/usage/", "/logs/", "/access/"} {
		answer, page := s.get(path)
		if answer.StatusCode != http.StatusOK || !strings.Contains(page, "Mendwire") {
			t.Errorf("%s: %d", path, answer.StatusCode)
		}
		found := files.FindAllStringSubmatch(page, -1)
		if len(found) < 3 {
			t.Errorf("%s names only %d files", path, len(found))
		}
		for _, file := range found {
			if answer, body := s.get(file[1]); answer.StatusCode != http.StatusOK || body == "" {
				t.Errorf("%s needs %s: %d", path, file[1], answer.StatusCode)
			}
		}
	}
	// A copy of the page has to come with the licenses of its parts.
	if answer, body := s.get("/LICENSES.txt"); answer.StatusCode != http.StatusOK || !strings.Contains(body, "\nreact 1") || !strings.Contains(body, "SIL OPEN FONT LICENSE") {
		t.Errorf("licenses: %d, %d characters", answer.StatusCode, len(body))
	}
}

func TestAnotherVersionOfThePage(t *testing.T) {
	t.Parallel()
	for name, about := range map[string]string{"older": `{"protocol":0}`, "broken": `{`} {
		folder := t.TempDir()
		if err := os.WriteFile(filepath.Join(folder, "mendwire.json"), []byte(about), 0o600); err != nil {
			t.Fatal(err)
		}
		server := &Server{App: folder}
		if _, _, err := server.Start(httptest.NewUnstartedServer(nil).Listener.Addr()); err == nil || !strings.Contains(err.Error(), "another version") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestHelpersCountForTheirOwnModel(t *testing.T) {
	t.Parallel()
	total := func(turns int, cost float64) journal.Total {
		return journal.Total{Turns: turns, Usage: llm.Usage{Input: 100 * turns, Cached: 10 * turns, Output: turns}, CostUSD: cost}
	}
	work := journal.WorkState{
		Kind: "triage", Model: "test/large", Total: total(6, 0.9), // the last requests have no known cost
		Agents: []journal.AgentState{{Name: "agent", Total: total(2, 0.5)}, {Name: "helper-1", Model: "test/small", Total: total(3, 0.125)}, {Name: "helper-2", Model: "test/small", Total: total(1, 0.125)}},
	}
	var activity Activity
	activity.add(work, false, time.UTC)
	activity.add(work, false, time.UTC)
	want := []Usage{{Model: "test/small", Works: 0, Total: total(8, 0.5)}, {Model: "test/large", Works: 2, Total: total(4, 1.3)}}
	for i, usage := range activity.Usage {
		if i >= len(want) || usage.Model != want[i].Model || usage.Works != want[i].Works || usage.Total.Usage != want[i].Total.Usage || math.Abs(usage.Total.CostUSD-want[i].Total.CostUSD) > 1e-9 {
			t.Errorf("usage %d: %+v", i, usage)
		}
	}
	if len(activity.Usage) != len(want) {
		t.Errorf("usage %+v", activity.Usage)
	}
}

func TestActivityAndLogs(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	notes, err := journal.Open(s.folder, journal.Start{Command: "triage", Project: "web"})
	if err != nil {
		t.Fatal(err)
	}
	work := notes.Begin(journal.Job{Kind: "triage", Model: "test/m", Runs: "agent", Subject: "left-pad"})
	work.Turn(journal.Turn{Agent: "agent", Usage: llm.Usage{Input: 100, Output: 10}, CostUSD: 0.5})
	work.End(0.5, false, nil)
	if err := notes.Close(0, nil); err != nil {
		t.Fatal(err)
	}
	s.get(s.first)

	activity := load[Activity](s, "/api/activity")
	if len(activity.Runs) != 1 || activity.Runs[0].State != journal.Finished || len(activity.Usage) != 1 || activity.Usage[0].Total.CostUSD != 0.5 || activity.Usage[0].Works != 1 {
		t.Fatalf("activity %+v", activity)
	}
	if run := load[journal.Run](s, "/api/runs/"+activity.Runs[0].ID); len(run.Works) != 1 || len(run.Works[0].Agents) != 1 {
		t.Errorf("run %+v", run)
	}
	if answer, _ := s.get("/api/runs/unknown"); answer.StatusCode != http.StatusNotFound {
		t.Errorf("an unknown run: %d", answer.StatusCode)
	}
	load[[]Line](s, "/api/logs")

	first, _ := s.get("/api/activity")
	same, body := s.do(http.MethodGet, "/api/activity", func(r *http.Request) { r.Header.Set("If-None-Match", first.Header.Get("Etag")) })
	if same.StatusCode != http.StatusNotModified || body != "" {
		t.Errorf("the same again: %d %q", same.StatusCode, body)
	}
}

func TestAccessIsNotAskedAllTheTime(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	s.get(s.first)
	for range 3 {
		load[[]access.Item](s, "/api/access")
		load[[]access.Item](s, "/api/access?fresh")
	}
	if s.asked != 1 {
		t.Errorf("asked %d times", s.asked)
	}
}

func TestWhatIsOpenOnGitHub(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	for number, branch := range []string{"mendwire/npm/left-pad", "mendwire/npm/next", "feature", "mendwire/npm/fork"} {
		pull := &github.PullRequest{Number: number + 1, State: "open", Title: branch, URL: "https://github.com/acme/web/pull/1", CreatedAt: time.Now()}
		pull.Head.Ref, pull.Head.SHA, pull.Head.Label = branch, branch, "acme:"+branch
		if strings.HasSuffix(branch, "fork") {
			pull.Head.Label = "stranger:" + branch
		}
		s.hub.Pulls = append(s.hub.Pulls, pull)
	}
	s.hub.Pulls[1].URL = "javascript:alert(1)"
	s.hub.Runs["mendwire/npm/left-pad"] = []github.WorkflowRun{
		{Path: "a", Status: "completed", Conclusion: "success"},
		{Path: "a", Status: "completed", Conclusion: "failure"}, // before somebody started it again
		{Path: "b", Status: "completed", Conclusion: "skipped"},
	}
	s.hub.Runs["mendwire/npm/next"] = []github.WorkflowRun{{Path: "a", Status: "completed", Conclusion: "failure"}, {Path: "b", Status: "queued"}}
	s.get(s.first)
	hub := load[Hub](s, "/api/github")
	if len(hub.Pulls) != 2 || hub.Repositories != 1 {
		t.Fatalf("pulls %+v, problems %v", hub.Pulls, hub.Problems)
	}
	checks := map[string]Checks{}
	for _, pull := range hub.Pulls {
		checks[pull.Title] = pull.Checks
		if strings.HasPrefix(pull.URL, "javascript") {
			t.Errorf("a link to %s", pull.URL)
		}
	}
	if checks["mendwire/npm/left-pad"] != ChecksPassed || checks["mendwire/npm/next"] != ChecksFailed {
		t.Errorf("checks %v", checks)
	}
	if blockers := load[[]Blocker](s, "/api/blockers"); len(blockers) != 2 || !blockers[0].Stops || blockers[1].Kind != FromPull {
		t.Errorf("blockers %+v", blockers)
	}
}

func TestWeaknesses(t *testing.T) {
	t.Parallel()
	one := func(tool, file string, line int) model.Weakness {
		return model.Weakness{Tool: tool, Rule: "r", File: file, Line: line, Severity: model.SeverityHigh}
	}
	old := one("gitleaks", "old.py", 1)
	old.Commit = "abc"
	run := func(folder string, looked []string, found ...model.Weakness) journal.Run {
		run := journal.Run{ID: rand.Text(), Repositories: []journal.Repository{{Name: "web", Folder: folder, Looked: looked, Weaknesses: len(found)}}}
		for _, weakness := range found {
			run.Weaknesses = append(run.Weaknesses, journal.Weakness{Repository: "web", Weakness: weakness})
		}
		return run
	}
	more := func(run journal.Run, number int) journal.Run {
		run.Repositories[0].Weaknesses += number
		return run
	}
	many := make([]model.Weakness, maxWeaknesses+1)
	for i := range many {
		many[i] = one("zizmor", "a.yml", i+1)
	}
	all := []string{"gitleaks", "gitleaks history", "zizmor", "trivy"}
	tests := []struct {
		name string
		runs []journal.Run // the newest first
		want string
		cut  bool
	}{
		{"nothing", nil, "", false},
		{"it is repaired", []journal.Run{run("", all), run("", all, one("zizmor", "a.yml", 1))}, "", false},
		{"it moved", []journal.Run{run("", all, one("zizmor", "a.yml", 9)), run("", all, one("zizmor", "a.yml", 1))}, "a.yml:9", false},
		{"twice in a file", []journal.Run{run("", all, one("zizmor", "a.yml", 1), one("zizmor", "a.yml", 2))}, "a.yml:1 a.yml:2", false},
		{"nobody looked again", []journal.Run{run("", nil), run("", all, one("zizmor", "a.yml", 1))}, "a.yml:1", false},
		{"only another tool looked again", []journal.Run{run("", []string{"zizmor"}), run("", all, one("gitleaks", "a.py", 1), one("zizmor", "a.yml", 1))}, "a.py:1", false},
		{"only the current files were read again", []journal.Run{run("", []string{"gitleaks"}), run("", all, one("gitleaks", "a.py", 1), old)}, "old.py:1", false},
		{"the tool could not read all", []journal.Run{run("", nil, one("zizmor", "a.yml", 3)), run("", all, one("zizmor", "a.yml", 1), one("zizmor", "b.yml", 1))}, "a.yml:3 b.yml:1", false},
		{"the same folder", []journal.Run{run("~/web", all), run("~/web", all, one("zizmor", "a.yml", 1))}, "", false},
		{"another folder with the same name", []journal.Run{run("~/new/web", all), run("~/old/web", all, one("zizmor", "a.yml", 1))}, "a.yml:1", false},
		{"more than the journal has", []journal.Run{more(run("", all, one("zizmor", "a.yml", 1)), 1)}, "a.yml:1", true},
		{"more, and the tool could not read all", []journal.Run{more(run("", nil, one("zizmor", "a.yml", 1)), 1)}, "a.yml:1", true},
		{"more, but all is repaired", []journal.Run{run("", all), more(run("", all, one("zizmor", "a.yml", 1)), 1)}, "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			found, cut := weaknesses(tt.runs)
			var got []string
			for _, weakness := range found {
				got = append(got, fmt.Sprintf("%s:%d", weakness.File, weakness.Line))
			}
			if strings.Join(got, " ") != tt.want || cut != tt.cut {
				t.Errorf("got %q, %v, want %q, %v", got, cut, tt.want, tt.cut)
			}
		})
	}
	if found, cut := weaknesses([]journal.Run{run("", all, many...)}); len(found) != maxWeaknesses || !cut {
		t.Errorf("%d problems, %v", len(found), cut)
	}
	script := one("zizmor", "a.yml", 1)
	script.URL = "javascript:alert(1)"
	if found, _ := weaknesses([]journal.Run{run("", all, script)}); found[0].URL != "" {
		t.Errorf("a link to %s", found[0].URL)
	}
}

func TestBlockers(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	run := func(command string, state journal.State, change func(*journal.Run)) journal.Run {
		run := journal.Run{ID: command + string(state), Start: journal.Start{Command: command}, State: state}
		if change != nil {
			change(&run)
		}
		return run
	}
	ready := func(r *journal.Run) {
		r.Updates = []journal.Update{{Repository: "acme/web", Package: "a", Status: "fixed", Ready: true}}
	}
	tests := []struct {
		name string
		runs []journal.Run
		hub  Hub
		want []Kind
	}{
		{"nothing", nil, Hub{}, nil},
		{"a failure that was fixed", []journal.Run{run("check", journal.Finished, nil), run("check", journal.Failed, nil)}, Hub{}, nil},
		{"a failure, and one that runs again", []journal.Run{run("check", journal.Running, nil), run("check", journal.Failed, nil)}, Hub{}, []Kind{FromRun}},
		{"stopped", []journal.Run{run("eval", journal.Stopped, nil)}, Hub{}, []Kind{FromRun}},
		{"updates nobody published", []journal.Run{run("run", journal.Finished, ready), run("publish", journal.Finished, nil)}, Hub{}, []Kind{FromUpdate}},
		{"updates that are published", []journal.Run{run("publish", journal.Finished, nil), run("run", journal.Finished, ready)}, Hub{}, nil},
		{"a refused pull request", []journal.Run{run("publish", journal.Finished, func(r *journal.Run) {
			r.Pulls = []journal.Pull{{Repository: "acme/web", Package: "a", Status: "failed"}, {Status: "created"}}
		})}, Hub{}, []Kind{FromPull}},
		{"what a run could not do", []journal.Run{run("run", journal.Failed, func(r *journal.Run) {
			r.Repositories = []journal.Repository{{Name: "acme/a", Error: "gone"}, {Name: "acme/b", Waiting: 2, Problems: []string{"x"}}, {Name: "acme/c"}}
			r.Updates = []journal.Update{{Status: "failed"}, {Status: "fixed", TestsBefore: "passed", TestsAfter: "failed"}, {Status: "fixed", TestsBefore: "failed", TestsAfter: "failed"}}
		})}, Hub{}, []Kind{FromRepository, FromRepository, FromTriage, FromUpdate, FromUpdate}},
		{"problems in own files", []journal.Run{run("check", journal.Finished, func(r *journal.Run) {
			r.Weaknesses = []journal.Weakness{
				{Repository: "acme/a", Tool: "gitleaks", Severity: model.SeverityCritical},
				{Repository: "acme/a", Tool: "zizmor", Severity: model.SeverityHigh},
				{Repository: "acme/b", Tool: "trivy"}, // nobody rated it
				{Repository: "acme/c", Tool: "zizmor", Severity: model.SeverityMedium},
			}
		})}, Hub{}, []Kind{FromFiles, FromFiles}},
		{"on GitHub", nil, Hub{
			Pulls: []Pull{
				{Checks: ChecksFailed, Created: now},
				{Checks: ChecksPassed, Created: now.Add(-8 * 24 * time.Hour)},
				{Checks: ChecksPassed, Created: now},
				{Checks: ChecksPassed, Draft: true, Created: now.Add(-8 * 24 * time.Hour)},
			},
			Workflows: []Workflow{{Name: "a", State: ChecksRunning}, {Name: "a", State: ChecksFailed}, {Name: "b", State: ChecksPassed}, {Name: "b", State: ChecksFailed}},
		}, []Kind{FromWorkflow, FromPull, FromPull}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var got []Kind
			for _, blocker := range Blockers(tt.runs, nil, tt.hub, now) {
				got = append(got, blocker.Kind)
				if blocker.Text == "" && blocker.Kind != FromPull {
					t.Errorf("%+v says nothing", blocker)
				}
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}
