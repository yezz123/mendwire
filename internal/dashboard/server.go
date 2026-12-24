// Package dashboard serves a page about what Mendwire does on this computer: the
// journal of its commands, what is open on GitHub, and what is missing.
//
// It is made for one person and one computer. It listens only on this computer,
// opens only with a key that the command prints, and only reads. It never holds a
// key of a model or of GitHub in an answer. The page itself is a program of its
// own, in the folder dashboard, and nothing else in Mendwire needs it.
package dashboard

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/yezz123/mendwire/internal/access"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/journal"
)

// Protocol is the version of the answers. The page says in its file
// mendwire.json which one it reads.
const Protocol = 1

const (
	fresh   = time.Minute // how long an answer about GitHub is good
	again   = 5 * time.Second
	maxRuns = 200  // commands with all their details
	maxLogs = 2000 // messages in one answer
)

// Server answers the page.
type Server struct {
	Reader *journal.Reader
	Config config.Config
	// Access looks at what is missing, and Keys opens GitHub. Both start from
	// nothing each time, because a person may have logged in since.
	Access func(context.Context) []access.Item
	Keys   func() *access.Keys
	// App is the folder with the built page.
	App     string
	Version string

	key    string
	cookie string
	app    *os.Root
	access cached[[]access.Item]
	hub    cached[Hub]
}

// Start prepares the server for an address, and returns its handler and the path
// that opens it.
func (s *Server) Start(address net.Addr) (handler http.Handler, first string, err error) {
	if s.app, err = os.OpenRoot(s.App); err != nil {
		return nil, "", err
	}
	if err := s.readable(); err != nil {
		return nil, "", errors.Join(err, s.app.Close())
	}
	_, port, _ := net.SplitHostPort(address.String())
	// Cookies do not know ports, and another program may use the same name.
	s.key, s.cookie = rand.Text(), "mendwire-"+port

	inside := http.NewServeMux()
	inside.HandleFunc("GET /api/activity", s.activity)
	inside.HandleFunc("GET /api/runs/{id}", s.run)
	inside.HandleFunc("GET /api/logs", s.logs)
	inside.HandleFunc("GET /api/access", s.showAccess)
	inside.HandleFunc("GET /api/github", s.showHub)
	inside.HandleFunc("GET /api/blockers", s.blockers)
	inside.HandleFunc("GET /", s.page)

	outside := http.NewServeMux()
	outside.HandleFunc("GET /open", s.open)
	setup := &access.Setup{Keys: s.Keys(), Address: "http://127.0.0.1:" + port, Back: "/access/"}
	outside.Handle("GET "+access.NewPath, s.known(http.HandlerFunc(setup.Begin)))
	// GitHub sends the browser here. The cookie does not come along then, and the
	// address has a secret of its own.
	outside.HandleFunc("GET "+access.CreatedPath, setup.Finish)
	outside.Handle("/", s.known(inside))
	return access.Here(address, guarded(outside)), "/open?key=" + s.key, nil
}

// readable makes sure that the page and this program understand each other.
func (s *Server) readable() error {
	data, err := fs.ReadFile(s.app.FS(), "mendwire.json")
	if err != nil {
		return fmt.Errorf("%s does not hold the dashboard: %w", s.App, err)
	}
	var about struct{ Protocol int }
	if err := json.Unmarshal(data, &about); err != nil || about.Protocol != Protocol {
		return fmt.Errorf("the dashboard in %s belongs to another version of Mendwire; build both from the same one", s.App)
	}
	return nil
}

// guarded sets what every answer needs, and refuses what a page of a stranger
// could send.
func guarded(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "this server only shows things", http.StatusMethodNotAllowed)
			return
		}
		header := w.Header()
		header.Set("X-Content-Type-Options", "nosniff")
		header.Set("X-Frame-Options", "DENY")
		header.Set("Referrer-Policy", "no-referrer")
		header.Set("Cross-Origin-Resource-Policy", "same-origin")
		header.Set("Cross-Origin-Opener-Policy", "same-origin")
		header.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// open trades the key from the command for a cookie, so that it does not stay in
// the address.
func (s *Server) open(w http.ResponseWriter, r *http.Request) {
	if !s.same(r.URL.Query().Get("key")) {
		refuse(w)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: s.cookie, Value: s.key, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode}) //nolint:gosec // without TLS, a secure cookie would not come back
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) same(key string) bool {
	return subtle.ConstantTimeCompare([]byte(key), []byte(s.key)) == 1
}

func (s *Server) known(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cookie, err := r.Cookie(s.cookie); err != nil || !s.same(cookie.Value) {
			refuse(w)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func refuse(w http.ResponseWriter) {
	http.Error(w, "Open the address that `mendwire dashboard` printed. It changes each time the command starts.", http.StatusUnauthorized)
}

// page serves the files of the app.
func (s *Server) page(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
	if info, err := s.app.Stat(cmp.Or(name, ".")); err == nil && info.IsDir() {
		name = path.Join(name, "index.html")
	}
	data, err := fs.ReadFile(s.app.FS(), name)
	if err != nil {
		s.missing(w, r)
		return
	}
	switch {
	case strings.HasSuffix(name, ".html"):
		describe(w.Header(), data)
	case strings.HasPrefix(name, "_next/static/"): // the name changes with the content
		w.Header().Set("Cache-Control", "private, max-age=31536000, immutable")
	}
	http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(data))
}

func (s *Server) missing(w http.ResponseWriter, r *http.Request) {
	data, err := fs.ReadFile(s.app.FS(), "404.html")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	describe(w.Header(), data)
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write(data)
}

// describe says what a page is, and which scripts may run in it.
func describe(header http.Header, page []byte) {
	header.Set("Content-Type", "text/html; charset=utf-8")
	header.Set("Content-Security-Policy", policy(page))
}

var inlineScript = regexp.MustCompile(`(?s)<script(?:\s[^>]*)?>(.*?)</script>`)

// policy allows the scripts that the page was built with, and no others. So a
// text from a journal or from GitHub can never become a program.
func policy(html []byte) string {
	scripts := []string{"'self'"}
	for _, script := range inlineScript.FindAllSubmatch(html, -1) {
		if len(script[1]) == 0 {
			continue
		}
		sum := sha256.Sum256(script[1])
		if hash := "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"; !slices.Contains(scripts, hash) {
			scripts = append(scripts, hash)
		}
	}
	return "default-src 'none'; script-src " + strings.Join(scripts, " ") +
		"; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'" +
		"; form-action 'none'; base-uri 'none'; frame-ancestors 'none'"
}

// answer sends JSON. A page that asks again gets it only when it has changed.
func answer(w http.ResponseWriter, r *http.Request, value any) {
	data, err := json.Marshal(value)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	sum := sha256.Sum256(data)
	tag := `"` + hex.EncodeToString(sum[:12]) + `"`
	header := w.Header()
	header.Set("Content-Type", "application/json")
	header.Set("Cache-Control", "no-cache")
	header.Set("Etag", tag)
	if r.Header.Get("If-None-Match") == tag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	_, _ = io.Copy(w, bytes.NewReader(data))
}

// Activity is what the commands did.
type Activity struct {
	Version string `json:"version"`
	// Runs are the newest commands, the last one first.
	Runs []Run `json:"runs"`
	// Usage sums up all commands that the journal still has, by day.
	Usage []Usage `json:"usage"`
}

// Run is a command without its log.
type Run struct {
	journal.Run
	Logs     []journal.LogLine `json:"logs,omitempty"`
	Warnings int               `json:"warnings"` // messages that are more than information
}

// Usage is what one model did on one day, for one kind of work.
type Usage struct {
	Day   string        `json:"day"`
	Model string        `json:"model"`
	Kind  string        `json:"kind"`
	Works int           `json:"works"`
	Total journal.Total `json:"total"`
}

func (s *Server) runs(w http.ResponseWriter) ([]journal.Run, bool) {
	runs, err := s.Reader.Runs(time.Now())
	if err != nil {
		http.Error(w, "the journal cannot be read", http.StatusInternalServerError)
		return nil, false
	}
	return runs, true
}

func (s *Server) activity(w http.ResponseWriter, r *http.Request) {
	runs, ok := s.runs(w)
	if !ok {
		return
	}
	answer(w, r, Summarize(s.Version, runs, time.Local))
}

// Summarize sums up the commands. A day is a day where the person is.
func Summarize(version string, runs []journal.Run, zone *time.Location) Activity {
	summary := Activity{Version: version, Runs: []Run{}, Usage: []Usage{}}
	for i, run := range runs {
		if i < maxRuns {
			short := Run{Run: run}
			for _, line := range run.Logs {
				if line.Level != "INFO" && line.Level != "DEBUG" {
					short.Warnings++
				}
			}
			summary.Runs = append(summary.Runs, short)
		}
		for _, work := range run.Works {
			summary.add(work, zone)
		}
	}
	slices.SortFunc(summary.Usage, func(a, b Usage) int {
		return cmp.Or(cmp.Compare(a.Day, b.Day), cmp.Compare(a.Model, b.Model), cmp.Compare(a.Kind, b.Kind))
	})
	return summary
}

func (a *Activity) add(work journal.WorkState, zone *time.Location) {
	day := work.Started.In(zone).Format(time.DateOnly)
	index := slices.IndexFunc(a.Usage, func(u Usage) bool { return u.Day == day && u.Model == work.Model && u.Kind == work.Kind })
	if index < 0 {
		index = len(a.Usage)
		a.Usage = append(a.Usage, Usage{Day: day, Model: work.Model, Kind: work.Kind})
	}
	usage := &a.Usage[index]
	usage.Works++
	usage.Total.Turns += work.Total.Turns
	usage.Total.Usage.Add(work.Total.Usage)
	usage.Total.CostUSD += work.Total.CostUSD
}

func (s *Server) run(w http.ResponseWriter, r *http.Request) {
	runs, ok := s.runs(w)
	if !ok {
		return
	}
	index := slices.IndexFunc(runs, func(run journal.Run) bool { return run.ID == r.PathValue("id") })
	if index < 0 {
		http.NotFound(w, r)
		return
	}
	answer(w, r, runs[index])
}

// Line is a message, and the command that it comes from.
type Line struct {
	Run     string `json:"run"`
	Command string `json:"command"`
	journal.LogLine
}

func (s *Server) logs(w http.ResponseWriter, r *http.Request) {
	runs, ok := s.runs(w)
	if !ok {
		return
	}
	lines := []Line{}
	for _, run := range runs {
		for _, line := range run.Logs {
			lines = append(lines, Line{run.ID, run.Start.Command, line})
		}
		if len(lines) >= maxLogs {
			break // the runs before this one are older
		}
	}
	slices.SortStableFunc(lines, func(a, b Line) int { return b.Time.Compare(a.Time) })
	answer(w, r, lines[:min(len(lines), maxLogs)])
}

// cached keeps an answer that takes a while. Only one request at a time asks for
// a new one, and the others wait for it.
type cached[T any] struct {
	mu    sync.Mutex
	value T
	at    time.Time
}

func (c *cached[T]) get(age time.Duration, find func() T) T {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.at.IsZero() || time.Since(c.at) > age {
		c.value, c.at = find(), time.Now()
	}
	return c.value
}

// age is how old an answer may be. A person can ask for a new one.
func age(r *http.Request) time.Duration {
	if r.URL.Query().Has("fresh") {
		return again
	}
	return fresh
}

// items and onGitHub go on when the browser has left, because the next request
// gets what they find.
func (s *Server) items(r *http.Request) []access.Item {
	return s.access.get(age(r), func() []access.Item { return s.Access(context.WithoutCancel(r.Context())) })
}

func (s *Server) onGitHub(r *http.Request) Hub {
	return s.hub.get(age(r), func() Hub { return ask(context.WithoutCancel(r.Context()), s.Keys(), s.Config) })
}

func (s *Server) showAccess(w http.ResponseWriter, r *http.Request) { answer(w, r, s.items(r)) }
func (s *Server) showHub(w http.ResponseWriter, r *http.Request)    { answer(w, r, s.onGitHub(r)) }

func (s *Server) blockers(w http.ResponseWriter, r *http.Request) {
	runs, ok := s.runs(w)
	if !ok {
		return
	}
	var items []access.Item
	var hub Hub
	var asked sync.WaitGroup
	asked.Go(func() { items = s.items(r) })
	asked.Go(func() { hub = s.onGitHub(r) })
	asked.Wait()
	answer(w, r, Blockers(runs, items, hub, time.Now()))
}
