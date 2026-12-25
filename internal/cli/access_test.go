package cli

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/yezz123/mendwire/internal/access"
	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/githubtest"
)

// loggedIn is a computer on which gh has a login.
type loggedIn struct{ localTools }

func (l loggedIn) Available(name string) bool { return name == "gh" || l.localTools.Available(name) }

func (l loggedIn) Run(ctx context.Context, command execx.Command) (string, error) {
	if command.Name == "gh" {
		_, err := io.WriteString(command.Stdout, githubtest.Token+"\n")
		return "", err
	}
	return l.localTools.Run(ctx, command)
}

func TestAccess(t *testing.T) {
	t.Parallel()
	hub, app := githubtest.New(t), newApp(t)
	app.Endpoints.GitHub, app.Runner, app.UseLogin = hub.URL(), loggedIn{}, true
	path := settings(t, "version: 1\nmode: pull-request\ntriage:\n  mode: watch\n  model: llmgateway/glm-5.4\nproviders: [{name: lead, url: 'https://lead.test', key: LEAD_KEY}]\nplan: {enabled: true, model: lead/m}\nrepositories:\n  - name: acme/web\n")

	text := app.do(ExitError, "access", "--config", path)
	contains(t, text, "GITHUB", "logged in as", "acme/web", "missing", "it is private", "create-app", "LLM_GATEWAY_API_KEY is not set", "the plan of a run", "LEAD_KEY is not set")
	if strings.Contains(text, githubtest.Token) {
		t.Error("it shows a token")
	}

	hub.Private = false
	app = newApp(t)
	app.Endpoints.GitHub, app.Runner, app.UseLogin = hub.URL(), loggedIn{}, true
	app.Getenv = environment(map[string]string{"LLM_GATEWAY_API_KEY": "secret-key", "LEAD_KEY": "secret-key"})
	app.do(ExitOK, "access", "--config", path, "--json")
	var items []access.Item
	if err := json.Unmarshal(app.stdout.Bytes(), &items); err != nil {
		t.Fatal(err)
	}
	if len(items) < 6 || strings.Contains(app.stdout.String(), "secret-key") {
		t.Errorf("items %+v", items)
	}
}

// screen is an output that a test reads while the command still runs.
type screen struct {
	mu   sync.Mutex
	text strings.Builder
	more chan struct{}
}

func (s *screen) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer func() { s.more <- struct{}{} }()
	return s.text.Write(p)
}

func TestCreateApp(t *testing.T) {
	t.Parallel()
	app, out := newApp(t), &screen{more: make(chan struct{}, 9)}
	app.Stdout, app.Apps = out, filepath.Join(t.TempDir(), "apps")
	ended := make(chan int, 1)
	go func() {
		ended <- app.Run(t.Context(), []string{"access", "create-app", "--no-browser", "--org", "acme"})
	}()
	<-out.more
	out.mu.Lock()
	address := regexp.MustCompile(`http://127\.0\.0\.1:\d+`).FindString(out.text.String())
	out.mu.Unlock()
	get := func(path string) (int, string) {
		request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, address+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		answer, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer answer.Body.Close()
		body, _ := io.ReadAll(answer.Body)
		return answer.StatusCode, string(body)
	}
	if code, page := get("/app/new?org=acme"); code != http.StatusOK || !strings.Contains(page, "organizations/acme") {
		t.Fatalf("%d\n%s", code, page)
	}
	// Without the state of the page, nobody can hand Mendwire an app of theirs.
	if code, _ := get("/app/created?code=theirs&state=guess"); code != http.StatusBadRequest {
		t.Errorf("a stranger's app: %d", code)
	}
	if entries, _ := os.ReadDir(app.Apps); len(entries) > 0 {
		t.Errorf("saved %v", entries)
	}
	select {
	case code := <-ended:
		t.Errorf("it ended early with %d", code)
	default:
	}
}

// browser remembers the programs that it was asked to run.
type browser struct{ ran *[]execx.Command }

func (browser) Available(string) bool { return true }

func (b browser) Run(_ context.Context, command execx.Command) (string, error) {
	*b.ran = append(*b.ran, command)
	return "", nil
}

func TestOpen(t *testing.T) {
	t.Parallel()
	const page = "http://127.0.0.1:4170/open"
	for system, want := range map[string]string{
		"darwin":  "open " + page,
		"windows": "rundll32 url.dll,FileProtocolHandler " + page,
		"linux":   "setsid --fork xdg-open " + page,
	} {
		if command := opener(system, page); command.Name+" "+strings.Join(command.Args, " ") != want {
			t.Errorf("%s: %s %q", system, command.Name, command.Args)
		}
	}
	var ran []execx.Command
	app := &App{Stdout: io.Discard, Stderr: io.Discard, Runner: browser{&ran}}
	if app.open(t.Context(), page); len(ran) != 1 {
		t.Errorf("ran %v", ran)
	}
}
