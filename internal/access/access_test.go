package access

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"html"
	"image/png"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/httpx"
)

// appKey is made once, because that takes a moment.
var appKey = sync.OnceValue(func() *rsa.PrivateKey {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return key
})

func appPEM() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(appKey())}))
}

// hub is a GitHub with one app, of acme, and some repositories.
type hub struct {
	*httptest.Server
	t *testing.T

	mu            sync.Mutex
	asked         []string // what each token of the app may do with contents
	changes       []string // and with workflows
	readsIssues   []string // and with issues
	installations string
	registered    string // what the app itself may ask for
	reachable     string
	lasts         time.Duration
}

func newHub(t *testing.T) *hub {
	t.Helper()
	h := &hub{
		t: t, lasts: time.Hour, reachable: `{"full_name":"acme/web"}`,
		installations: `[{"id":7,"account":{"login":"Acme"},"permissions":{"metadata":"read","contents":"write","pull_requests":"write","issues":"write","actions":"read"}}]`,
		registered:    `{"metadata":"read","contents":"write","pull_requests":"write","issues":"write","actions":"read"}`,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /user", h.user)
	mux.HandleFunc("GET /repos/{owner}/{name}", h.repository)
	mux.HandleFunc("GET /app/installations", func(w http.ResponseWriter, r *http.Request) {
		h.signed(r)
		h.mu.Lock()
		defer h.mu.Unlock()
		fmt.Fprint(w, h.installations)
	})
	mux.HandleFunc("GET /app", func(w http.ResponseWriter, r *http.Request) {
		h.signed(r)
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.registered == "" {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		fmt.Fprintf(w, `{"id":42,"slug":"mendwire-acme","name":"mendwire - acme","owner":{"login":"Acme","type":"User"},"permissions":%s}`, h.registered)
	})
	mux.HandleFunc("POST /app/installations/7/access_tokens", func(w http.ResponseWriter, r *http.Request) {
		h.signed(r)
		var request struct{ Permissions map[string]string }
		_ = json.NewDecoder(r.Body).Decode(&request)
		h.mu.Lock()
		defer h.mu.Unlock()
		h.asked = append(h.asked, request.Permissions["contents"])
		h.changes = append(h.changes, request.Permissions["workflows"])
		h.readsIssues = append(h.readsIssues, request.Permissions["issues"])
		fmt.Fprintf(w, `{"token":"app-%s-%d","expires_at":%q}`, request.Permissions["contents"], len(h.asked), time.Now().Add(h.lasts).Format(time.RFC3339))
	})
	mux.HandleFunc("GET /installation/repositories", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"total_count":1,"repositories":[%s]}`, h.reachable)
	})
	mux.HandleFunc("POST /app-manifests/the-code/conversions", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": 42, "slug": "mendwire-acme", "name": "Mendwire <acme>", "pem": appPEM(), "owner": map[string]string{"login": "Acme", "type": "Organization"},
			"client_secret": "never-kept", "webhook_secret": "never-kept",
		})
	})
	h.Server = httptest.NewServer(mux)
	t.Cleanup(h.Close)
	return h
}

// signed checks that the app itself asks.
func (h *hub) signed(r *http.Request) {
	parts := strings.Split(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), ".")
	if len(parts) != 3 {
		h.t.Errorf("%s has no token of the app", r.URL)
		return
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	signature, _ := base64.RawURLEncoding.DecodeString(parts[2])
	if err := rsa.VerifyPKCS1v15(&appKey().PublicKey, crypto.SHA256, sum[:], signature); err != nil {
		h.t.Errorf("%s: %v", r.URL, err)
	}
	var claims struct {
		Iss      string
		Iat, Exp int64
	}
	data, _ := base64.RawURLEncoding.DecodeString(parts[1])
	_ = json.Unmarshal(data, &claims)
	if now := time.Now().Unix(); claims.Iss != "42" || claims.Iat >= now || claims.Exp <= now || claims.Exp-claims.Iat > 600 {
		h.t.Errorf("claims %+v", claims)
	}
}

func (h *hub) user(w http.ResponseWriter, r *http.Request) {
	switch r.Header.Get("Authorization") {
	case "Bearer gh-token":
		w.Header().Set("X-OAuth-Scopes", "gist, repo")
	case "Bearer strong":
		w.Header().Set("X-OAuth-Scopes", "repo, workflow")
	case "Bearer weak":
		w.Header().Set("X-OAuth-Scopes", "gist")
	case "Bearer fine":
	default:
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	fmt.Fprint(w, `{"login":"ana"}`)
}

// repository knows a public web, a private vault, an archived old, and quiet
// without issues. Without a key, the private one is not there.
func (h *hub) repository(w http.ResponseWriter, r *http.Request) {
	name, key := r.PathValue("name"), r.Header.Get("Authorization")
	if name == "nowhere" || name == "vault" && key == "" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	fmt.Fprintf(w, `{"full_name":"%s/%s","private":%t,"archived":%t,"has_issues":%t,"permissions":{"push":%t}}`,
		r.PathValue("owner"), name, name == "vault", name == "old", name != "quiet", key == "Bearer gh-token")
}

// tools has the programs of a computer, and the token of gh.
type tools struct {
	programs string
	token    string

	mu   sync.Mutex
	runs int
}

func (f *tools) Available(name string) bool {
	return strings.Contains(" "+f.programs+" ", " "+name+" ")
}

func (f *tools) Run(_ context.Context, command execx.Command) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.runs++
	if command.String() != "gh auth token --hostname github.com" || command.Stdout == nil {
		return "", fmt.Errorf("unexpected command %s", command)
	}
	if f.token == "" {
		return "no oauth token found", errors.New("exit status 1")
	}
	_, err := fmt.Fprintln(command.Stdout, f.token)
	return "", err
}

func (h *hub) keys(runner execx.Runner, variables map[string]string) *Keys {
	return &Keys{
		Getenv: func(name string) string { return variables[name] }, Runner: runner, Apps: filepath.Join(h.t.TempDir(), "apps"), UseLogin: true,
		GitHub: func(token string) *github.Client { return github.New(httpx.New("test"), h.URL, token) },
	}
}

func (h *hub) app() github.App {
	app := github.App{ID: 42, Slug: "mendwire-acme", Name: "Mendwire acme", Key: appPEM()}
	app.Owner.Login = "Acme"
	return app
}

func TestWhichKeyIsUsed(t *testing.T) {
	t.Parallel()
	all := map[string]string{ReadVariable: "r", WriteVariable: "w", "GITHUB_TOKEN": "g"}
	tests := []struct {
		name                string
		variables           map[string]string
		app, login          bool
		read, write, issues string
	}{
		{name: "nothing"},
		{"every variable", all, true, true, "r", "w", "w"},
		{"the app", nil, true, true, "app-read-1", "app-write-2", "app-write-2"},
		{"only gh, which never reads for a run", nil, false, true, "", "gh-token", "gh-token"},
		{"gh and an everyday token", map[string]string{"GH_TOKEN": "g"}, false, true, "", "gh-token", "g"},
		{"a workflow uses only what it was given", map[string]string{HereVariable: "acme/security"}, true, true, "", "", ""},
		{"a workflow for its own issues", map[string]string{HereVariable: "acme/security", "GITHUB_TOKEN": "g", WriteVariable: "w"}, true, true, "", "w", "g"},
		{"a workflow for the issues of another", map[string]string{HereVariable: "acme/other", "GITHUB_TOKEN": "g"}, true, true, "", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h, runner := newHub(t), &tools{programs: "gh"}
			if tt.login {
				runner.token = "gh-token"
			}
			keys := h.keys(runner, tt.variables)
			if tt.app {
				if err := keys.Save(h.app()); err != nil {
					t.Fatal(err)
				}
			}
			for _, use := range []struct {
				job, want string
				find      func(context.Context, string) (Key, error)
			}{{"acme", tt.read, keys.Read}, {"acme", tt.write, keys.Write}, {"acme/security", tt.issues, keys.Issues}} {
				key, err := use.find(t.Context(), use.job)
				if err != nil || key.Token != use.want || (key.From == "") != (use.want == "") {
					t.Errorf("key %+v, %v, want %q", key, err, use.want)
				}
			}
		})
	}
}

// Code of the projects runs beside the token for a run, and the issues tell
// where a project is vulnerable.
func TestOnlyAPersonLooksAtIssues(t *testing.T) {
	t.Parallel()
	h := newHub(t)
	keys := h.keys(&tools{}, nil)
	if err := keys.Save(h.app()); err != nil {
		t.Fatal(err)
	}
	run, err := keys.Read(t.Context(), "acme")
	if look := keys.Look(t.Context(), "acme"); err != nil || look.Token == run.Token {
		t.Errorf("both use %q, %v", look.Token, err)
	}
	if got := strings.Join(h.readsIssues, ","); got != ",read" || strings.Join(h.asked, ",") != "read,read" {
		t.Errorf("asked for issues: %q, contents: %v", got, h.asked)
	}
}

func TestTokensOfTheAppAreLentAgain(t *testing.T) {
	t.Parallel()
	h := newHub(t)
	keys := h.keys(&tools{}, nil)
	if err := keys.Save(h.app()); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if _, err := keys.Read(t.Context(), "ACME"); err != nil {
			t.Fatal(err)
		}
	}
	if len(h.asked) != 1 {
		t.Errorf("asked %v", h.asked)
	}
	h.lasts = time.Minute // and an old one is not
	keys.lent = nil
	for range 2 {
		if _, err := keys.Read(t.Context(), "acme"); err != nil {
			t.Fatal(err)
		}
	}
	if len(h.asked) != 3 {
		t.Errorf("asked %v", h.asked)
	}
}

func TestAnAppThatIsNotReady(t *testing.T) {
	t.Parallel()
	for name, installations := range map[string]string{
		"not installed": `[]`,
		"suspended":     `[{"id":7,"account":{"login":"acme"},"suspended_at":"2026-12-01T00:00:00Z","permissions":{"contents":"write"}}]`,
		"lacks":         `[{"id":7,"account":{"login":"acme"},"permissions":{"metadata":"read","contents":"read"}}]`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHub(t)
			h.installations = installations
			keys := h.keys(&tools{programs: "gh", token: "gh-token"}, nil)
			if err := keys.Save(h.app()); err != nil {
				t.Fatal(err)
			}
			// It must not quietly take the login of gh, and act as a person.
			key, err := keys.Write(t.Context(), "acme")
			if key.Token != "" || err == nil || !strings.Contains(err.Error(), name) || !strings.Contains(err.Error(), "https://github.com/apps/mendwire-acme/") {
				t.Errorf("key %+v, %v", key, err)
			}
		})
	}
}

// canRepair is the installation of an app that may change workflows.
const canRepair = `[{"id":7,"account":{"login":"Acme","type":"Organization"},"html_url":"https://github.com/organizations/acme/settings/installations/7",
	"permissions":{"metadata":"read","contents":"write","pull_requests":"write","issues":"write","actions":"read","workflows":"write"}}]`

// The permission is only in the token for repairs of workflows, so no other step
// can use it.
func TestOnlyRepairsOfWorkflowsMayChangeThem(t *testing.T) {
	t.Parallel()
	h := newHub(t)
	h.installations = canRepair
	keys := h.keys(&tools{}, nil)
	if err := keys.Save(h.app()); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, find := range []func(context.Context, string) (Key, error){keys.Read, keys.Write, keys.Workflows, keys.Write, keys.Workflows, keys.Issues} {
		key, err := find(t.Context(), "acme")
		if err != nil {
			t.Fatal(err)
		}
		seen[key.Token] = true
	}
	if got := strings.Join(h.changes, ","); got != ",,write" || len(seen) != 3 {
		t.Errorf("asked for workflows: %q, tokens %v", got, seen)
	}
}

// Without the permission, only the repairs of workflows stop.
func TestAnAppWithoutThePermissionForWorkflows(t *testing.T) {
	t.Parallel()
	const without = `{"metadata":"read","contents":"write","pull_requests":"write","issues":"write","actions":"read"}`
	const person = `"account":{"login":"Acme","type":"User"},"html_url":"https://github.com/settings/installations/7"`
	for name, tt := range map[string]struct{ installation, registered, steps string }{
		"a person": {
			person, without,
			"; add it at https://github.com/settings/apps/mendwire-acme/permissions, and then accept it at https://github.com/settings/installations/7",
		},
		"the first step is done": {
			person, strings.Replace(without, "}", `,"workflows":"write"}`, 1),
			"(workflows: write); accept it at https://github.com/settings/installations/7",
		},
		"an organization, and GitHub does not describe the app": {
			`"account":{"login":"Acme","type":"Organization"}`, "",
			"; add it at https://github.com/organizations/Acme/settings/apps/mendwire-acme/permissions, and then accept it at https://github.com/apps/mendwire-acme/installations/new",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHub(t)
			h.installations, h.registered = `[{"id":7,`+tt.installation+`,"permissions":`+without+`}]`, tt.registered
			keys := h.keys(&tools{programs: "gh", token: "strong"}, nil)
			if err := keys.Save(h.app()); err != nil {
				t.Fatal(err)
			}
			if key, err := keys.Write(t.Context(), "acme"); err != nil || key.Token == "" {
				t.Errorf("updates: %+v, %v", key, err)
			}
			key, err := keys.Workflows(t.Context(), "acme")
			if err == nil || key.Token != "" {
				t.Fatalf("key %+v, %v", key, err)
			}
			if !strings.Contains(err.Error(), "(workflows: write)") || !strings.HasSuffix(err.Error(), tt.steps) {
				t.Errorf("no %q in %v", tt.steps, err)
			}
			// The updates still work, so this is no reason to stop.
			item := keys.checkApps(t.Context(), config.Default())[0]
			if item.State != Ready || !strings.Contains(item.Text, "(workflows: write)") || !strings.Contains(item.Fix, "ccept it at") {
				t.Errorf("item %+v", item)
			}
		})
	}
}

func TestCheckTheKeysForWorkflows(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		variables     map[string]string
		login         string
		installations string // of an app, if there is one
		off           bool
		state         State
		text, fix     string
	}{
		"the option is off":      {off: true, login: "strong"},
		"no key":                 {state: Missing, text: "there is no key", fix: "create-app"},
		"gh without the scope":   {login: "gh-token", state: Missing, text: "the login of gh may not change workflows", fix: "gh auth refresh --scopes workflow"},
		"gh with the scope":      {login: "strong", state: Ready, text: "repairs come from the login of gh"},
		"a token without scopes": {variables: map[string]string{WriteVariable: "fine"}, state: Ready, text: "GitHub does not say"},
		"an old token":           {variables: map[string]string{WriteVariable: "weak"}, state: Missing, text: "may not change workflows", fix: "Create a token"},
		"an app":                 {installations: canRepair, state: Ready, text: "the GitHub App mendwire-acme"},
		"an app that lacks it":   {installations: strings.Replace(canRepair, `,"workflows":"write"`, "", 1), login: "strong", state: Missing, text: "lacks a permission (workflows: write)", fix: "Finish"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHub(t)
			keys := h.keys(&tools{programs: "gh", token: tt.login}, tt.variables)
			if tt.installations != "" {
				h.installations = tt.installations
				if err := keys.Save(h.app()); err != nil {
					t.Fatal(err)
				}
			}
			cfg := config.Default()
			cfg.Mode = config.ModePullRequest
			cfg.Scanners = config.Scanners{Zizmor: true, FixWorkflows: !tt.off}
			cfg.Repositories = []config.Repository{{Name: "acme/web"}, {Name: "Acme/api"}}
			var found []Item
			for _, item := range keys.Check(t.Context(), cfg, nil) {
				if strings.HasPrefix(item.Name, "Workflows of") {
					found = append(found, item)
				}
			}
			if tt.off {
				if len(found) != 0 {
					t.Errorf("items %+v", found)
				}
				return
			}
			if len(found) != 1 || found[0].State != tt.state || !strings.Contains(found[0].Text, tt.text) || !strings.Contains(found[0].Fix, tt.fix) {
				t.Errorf("items %+v", found)
			}
		})
	}
}

func TestSaveKeepsAnEarlierApp(t *testing.T) {
	t.Parallel()
	h := newHub(t)
	keys, app := h.keys(&tools{}, nil), h.app()
	for _, id := range []int64{42, 43} {
		app.ID = id
		if err := keys.Save(app); err != nil {
			t.Fatal(err)
		}
	}
	found, ok, err := keys.App("acme")
	if err != nil || !ok || found.ID != 43 || len(keys.Owners()) != 1 {
		t.Errorf("app %d, %t, %v, owners %v", found.ID, ok, err, keys.Owners())
	}
	for _, file := range []string{"acme.json", "acme.json.42"} {
		info, err := os.Stat(filepath.Join(keys.Apps, file))
		if err != nil {
			t.Fatal(err)
		}
		if mode := info.Mode().Perm(); mode != 0o600 && runtime.GOOS != "windows" {
			t.Errorf("%s has the mode %o", file, mode)
		}
	}
	app.Owner.Login = "../../elsewhere"
	if err := keys.Save(app); err == nil {
		t.Error("an owner chose the folder")
	}
}

func TestTheSetupPages(t *testing.T) {
	t.Parallel()
	h := newHub(t)
	keys := h.keys(&tools{programs: "gh", token: "gh-token"}, nil)
	var made []string
	setup := &Setup{Keys: keys, Address: "http://127.0.0.1:4100", Done: func(app github.App) { made = append(made, app.Slug) }}
	mux := http.NewServeMux()
	setup.Routes(mux)
	get := func(path string) (int, string) {
		answer := httptest.NewRecorder()
		mux.ServeHTTP(answer, httptest.NewRequest(http.MethodGet, path, nil))
		return answer.Code, html.UnescapeString(answer.Body.String())
	}

	_, page := get(NewPath)
	for _, part := range []string{
		`action="https://github.com/settings/apps/new?state=`, `"name":"mendwire - ana"`, `"public":false`, `"active":false`,
		`"redirect_url":"http://127.0.0.1:4100/app/created"`, `"contents":"write"`, `"pull_requests":"write"`,
	} {
		if !strings.Contains(page, part) {
			t.Errorf("no %s in\n%s", part, page)
		}
	}
	asks := func(page string) string {
		return regexp.MustCompile(`"default_permissions":(\{[^}]*\})`).FindStringSubmatch(page)[1]
	}
	const updates = `{"actions":"read","contents":"write","issues":"write","metadata":"read","pull_requests":"write"`
	if got := asks(page); got != updates+`,"workflows":"write"}` || strings.Count(page, "<li>") != 6 {
		t.Errorf("the app asks for %s, and the page shows\n%s", got, page)
	}
	setup.NoWorkflows = true
	if _, page := get(NewPath); asks(page) != updates+"}" || strings.Count(page, "<li>") != 5 || strings.Contains(page, "Workflows:") {
		t.Errorf("a person wants no repairs of workflows, and the app asks for %s:\n%s", asks(page), page)
	}
	if code, _ := get(NewPath + "?org=" + url.QueryEscape(`x"/../y`)); code != http.StatusBadRequest {
		t.Errorf("a wrong organization: %d", code)
	}
	_, page = get(NewPath + "?org=acme")
	state := regexp.MustCompile(`organizations/acme/settings/apps/new\?state=([A-Z0-9]+)"`).FindStringSubmatch(page)
	if state == nil {
		t.Fatalf("no form for the organization in\n%s", page)
	}

	for _, wrong := range []string{"", "?code=the-code", "?code=the-code&state=GUESS", "?state=" + state[1]} {
		if code, _ := get(CreatedPath + wrong); code != http.StatusBadRequest {
			t.Errorf("%s: %d", wrong, code)
		}
		setup.state = state[1] // each try is good for one answer
	}
	code, page := get(CreatedPath + "?code=the-code&state=" + state[1])
	if code != http.StatusOK || !strings.Contains(page, InstallPage(h.app())) || strings.Contains(page, "PRIVATE KEY") || len(made) != 1 {
		t.Errorf("%d, made %v\n%s", code, made, page)
	}
	for _, part := range []string{
		`href="https://github.com/organizations/Acme/settings/apps/mendwire-acme"`, `href="data:image/png;base64,` + base64.StdEncoding.EncodeToString(logo),
	} {
		if !strings.Contains(page, part) {
			t.Errorf("no way to add the logo: %.80s", part)
		}
	}
	if again, _ := get(CreatedPath + "?code=the-code&state=" + state[1]); again != http.StatusBadRequest {
		t.Errorf("the same answer worked twice: %d", again)
	}
	saved, err := os.ReadFile(filepath.Join(keys.Apps, "acme.json"))
	if err != nil || strings.Contains(string(saved), "never-kept") {
		t.Errorf("saved %v\n%s", err, saved)
	}
}

func TestTheNameOfAnApp(t *testing.T) {
	t.Parallel()
	setup := &Setup{Keys: newHub(t).keys(&tools{}, nil)}
	for owner, want := range map[string]string{
		"acme":                    "mendwire - acme",
		"a-name-of-23-characters": "mendwire - a-name-of-23-characters",
		"the-longest-name-that-an-account-can-ha": "mendwire - the-longest-name-that-a",
	} {
		if got := setup.name(t.Context(), owner); got != want || len(got) > maxName {
			t.Errorf("%s: %q, want %q", owner, got, want)
		}
	}
	setup.Name = "acme updates"
	if got := setup.name(t.Context(), "acme"); got != "acme updates" {
		t.Errorf("a person chose a name, and got %q", got)
	}
}

// GitHub takes a PNG below 1 MB.
func TestTheLogo(t *testing.T) {
	t.Parallel()
	picture, err := png.DecodeConfig(bytes.NewReader(logo))
	if err != nil || picture.Width != picture.Height || picture.Width < 200 || len(logo) > 1<<20 {
		t.Errorf("%d x %d, %d bytes, %v", picture.Width, picture.Height, len(logo), err)
	}
}

func TestHereRefusesOtherNames(t *testing.T) {
	t.Parallel()
	server := httptest.NewUnstartedServer(nil)
	server.Config.Handler = Here(server.Listener.Addr(), http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.Start()
	t.Cleanup(server.Close)
	for host, want := range map[string]int{"": http.StatusOK, "evil.test": http.StatusMisdirectedRequest} {
		request, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, nil)
		request.Host = host
		answer, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		_ = answer.Body.Close()
		if answer.StatusCode != want {
			t.Errorf("%q: %d", host, answer.StatusCode)
		}
	}
}

func TestCheck(t *testing.T) {
	t.Parallel()
	settings := func(names ...string) config.Config {
		cfg := config.Default()
		cfg.Mode = config.ModePullRequest
		for _, name := range names {
			cfg.Repositories = append(cfg.Repositories, config.Repository{Name: name})
		}
		return cfg
	}
	tests := []struct {
		name      string
		runner    *tools
		variables map[string]string
		app       bool
		cfg       config.Config
		want      map[string]string // the state and a part of the text, by name
	}{
		{
			"nothing at all", &tools{}, nil, false, settings("acme/web", "acme/vault"),
			map[string]string{
				"gh": "optional not installed", "GitHub App": "optional none", ReadVariable: "optional not set", WriteVariable: "optional not set",
				"acme/web": "missing no key that opens", "acme/vault": "missing without a login", "git": "missing not installed", "docker": "optional not installed",
			},
		},
		{
			"gh", &tools{programs: "gh git", token: "gh-token"}, nil, false, settings("acme/web", "acme/vault", "acme/old", "acme/nowhere"),
			map[string]string{
				"gh": "ready logged in as ana", "acme/web": "ready the login of gh", "acme/vault": "missing no key that only reads",
				"acme/old": "broken archived", "acme/nowhere": "missing does not show it to the login of gh", "git": "ready clones",
			},
		},
		{
			"gh without a login", &tools{programs: "gh"}, nil, false, settings(),
			map[string]string{"gh": "optional no login", "git": "optional not installed"},
		},
		{
			"gh that cannot write", &tools{programs: "gh", token: "weak"}, nil, false, settings("acme/web"),
			map[string]string{"gh": "broken cannot write", "acme/web": "missing may not write here"},
		},
		{
			"an app for some repositories", &tools{}, nil, true, settings("acme/web", "acme/vault"),
			map[string]string{"mendwire - acme": "ready installed for Acme, but lacks", "acme/web": "ready the GitHub App mendwire-acme", "acme/vault": "missing may not open it"},
		},
		{
			"tokens", &tools{},
			map[string]string{ReadVariable: "wrong", WriteVariable: "fine"},
			false, settings(),
			map[string]string{ReadVariable: "broken wrong or too old", WriteVariable: "ready belongs to ana"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h := newHub(t)
			keys := h.keys(tt.runner, tt.variables)
			if tt.app {
				if err := keys.Save(h.app()); err != nil {
					t.Fatal(err)
				}
			}
			found := map[string]Item{}
			for _, item := range keys.Check(t.Context(), tt.cfg, nil) {
				found[item.Name] = item
				if item.Blocks() && item.Fix == "" {
					t.Errorf("%s does not say what to do", item.Name)
				}
			}
			for name, want := range tt.want {
				state, text, _ := strings.Cut(want, " ")
				if item := found[name]; string(item.State) != state || !strings.Contains(item.Text, text) {
					t.Errorf("%s is %s: %q, want %s", name, item.State, item.Text, want)
				}
			}
		})
	}
}

func TestCheckTheTracker(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]State{"acme/security": Ready, "acme/quiet": Broken, "acme/nowhere": Missing} {
		cfg := config.Default()
		cfg.Tracker.Repository = name
		h := newHub(t)
		items := h.keys(&tools{programs: "gh", token: "gh-token"}, nil).checkRepositories(t.Context(), cfg)
		if len(items) != 1 || items[0].State != want {
			t.Errorf("%s: %+v, want %s", name, items, want)
		}
	}
}
