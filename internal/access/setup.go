package access

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"html/template"
	"maps"
	"net"
	"net/http"
	"strings"
	"sync"

	"github.com/yezz123/mendwire/internal/github"
)

// The paths of a Setup.
const (
	NewPath     = "/app/new"
	CreatedPath = "/app/created"
)

const project = "https://github.com/yezz123/mendwire"

// maxName is the longest name that GitHub takes for an app.
const maxName = 34

// Setup lets a person create a GitHub App. It fills in GitHub's own form, and the
// person confirms it there. GitHub then sends the browser back with a code, which
// Setup turns into the app and its key. No password or token passes through here.
type Setup struct {
	Keys *Keys
	// Address is where the browser finds these pages, such as
	// "http://127.0.0.1:4100".
	Address string
	// NoWorkflows leaves out the permission to change workflows, for a person
	// who wants no repairs of them.
	NoWorkflows bool
	// Name is a name for the app. Without one, it comes from the owner.
	Name string
	// Back is where a person goes when all is done, if there is such a page.
	Back string
	// Done hears of a new app. It may be nil.
	Done func(github.App)

	mu    sync.Mutex
	state string // of the form that was shown last
}

//go:embed setup.html
var setupPage string

// GitHub takes the logo of an app only from a person, on the app's own page. So
// Mendwire hands it over. docs/logo/draw.py makes the file.
//
//go:embed logo.png
var logo []byte

var setupTemplate = template.Must(template.New("setup").Parse(setupPage))

// page is what the template shows.
type page struct {
	Title, Problem string
	// The form for GitHub.
	Action, Manifest string
	Permissions      []string
	// The new app.
	App               *github.App
	Install, Settings string
	Logo              template.URL
	Back              string
}

// Routes adds the pages to a server.
func (s *Setup) Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET "+NewPath, s.Begin)
	mux.HandleFunc("GET "+CreatedPath, s.Finish)
}

// Begin shows the form for GitHub.
func (s *Setup) Begin(w http.ResponseWriter, r *http.Request) {
	owner := r.URL.Query().Get("org")
	action := "https://github.com/settings/apps/new"
	if owner != "" {
		if !ownerPattern.MatchString(owner) {
			show(w, http.StatusBadRequest, page{Title: "Create a GitHub App", Problem: "This is not the name of an organization."})
			return
		}
		action = "https://github.com/organizations/" + owner + "/settings/apps/new"
	}
	manifest, err := json.Marshal(s.manifest(r.Context(), owner))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	state := rand.Text()
	s.mu.Lock()
	s.state = state
	s.mu.Unlock()
	permissions := []string{
		"Metadata: read, which every app has",
		"Contents: read and write, for the branches with updates",
		"Pull requests: read and write",
		"Issues: read and write, for the tracker",
		"Actions: read, for the logs of failed checks",
	}
	if !s.NoWorkflows {
		permissions = append(permissions, "Workflows: read and write, for repairs of GitHub Actions workflows, if you turn them on")
	}
	show(w, http.StatusOK, page{
		Title: "Create a GitHub App", Action: action + "?state=" + state, Manifest: string(manifest), Permissions: permissions,
	})
}

// manifest describes the app to GitHub.
func (s *Setup) manifest(ctx context.Context, owner string) map[string]any {
	permissions := maps.Clone(writing)
	if !s.NoWorkflows {
		maps.Copy(permissions, repairing)
	}
	return map[string]any{
		"name": s.name(ctx, owner), "url": project, "public": false,
		"description":         "Opens tested pull requests with security updates. It never merges them.",
		"redirect_url":        s.Address + CreatedPath,
		"default_permissions": permissions, "default_events": []string{},
		// GitHub wants an address for events, even when there are none.
		"hook_attributes": map[string]any{"url": project, "active": false},
	}
}

// name suggests a name. No two apps on GitHub can have the same one, and a person
// can still change it there.
func (s *Setup) name(ctx context.Context, owner string) string {
	name := s.Name
	if name == "" && owner == "" {
		if login := s.Keys.Login(ctx); login.Token != "" {
			if user, _, err := s.Keys.GitHub(login.Token).User(ctx); err == nil {
				owner = user.Login
			}
		}
	}
	if name == "" {
		if owner == "" {
			owner = strings.ToLower(rand.Text()[:6])
		}
		name = "mendwire - " + owner
	}
	// The name of an account can have 39 characters, so a long one loses its end.
	return strings.TrimRight(name[:min(len(name), maxName)], " -")
}

// Finish is where GitHub sends the browser with the code.
func (s *Setup) Finish(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	s.mu.Lock()
	known := s.state != "" && subtle.ConstantTimeCompare([]byte(s.state), []byte(query.Get("state"))) == 1
	if known {
		s.state = "" // it is good for one app
	}
	s.mu.Unlock()
	if code := query.Get("code"); !known || code == "" {
		show(w, http.StatusBadRequest, page{Title: "This page is out of date", Problem: "Start again, and use the page that opens last."})
		return
	}
	app, err := s.Keys.GitHub("").CreateApp(r.Context(), query.Get("code"))
	if err == nil {
		err = s.Keys.Save(app)
	}
	if err != nil {
		show(w, http.StatusBadGateway, page{Title: "The app is not ready", Problem: err.Error()})
		return
	}
	if s.Done != nil {
		defer s.Done(app)
	}
	show(w, http.StatusOK, page{
		Title: app.Name + " is ready", App: &app, Install: InstallPage(app), Settings: SettingsPage(app), Back: s.Back,
		Logo: template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(logo)), //nolint:gosec // a file of Mendwire's own
	})
}

func show(w http.ResponseWriter, status int, content page) {
	header := w.Header()
	header.Set("Content-Type", "text/html; charset=utf-8")
	header.Set("Cache-Control", "no-store")
	header.Set("Referrer-Policy", "origin") // the rest of the address holds a code
	header.Set("X-Frame-Options", "DENY")
	header.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action https://github.com; base-uri 'none'; frame-ancestors 'none'")
	w.WriteHeader(status)
	_ = setupTemplate.Execute(w, content)
}

// Here lets only requests through that were made for an address of this
// computer. A website can point its own name at this computer, but the name
// stays in the request.
func Here(listener net.Addr, next http.Handler) http.Handler {
	_, port, _ := net.SplitHostPort(listener.String())
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "127.0.0.1:"+port && r.Host != "localhost:"+port {
			http.Error(w, "this server only answers to its own address", http.StatusMisdirectedRequest)
			return
		}
		next.ServeHTTP(w, r)
	})
}
