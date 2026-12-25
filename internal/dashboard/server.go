// Package dashboard serves a page about what Mendwire does: the journal of its
// commands on this computer and in workflows on GitHub, what is open there, and
// what is missing.
//
// It is made for one person and one computer. It listens only on this computer,
// opens only with a key that the command prints, and only reads. It never holds a
// key of a model or of GitHub in an answer. The page itself is a program of its
// own, in the folder dashboard, and nothing else in Mendwire needs it.
package dashboard

import (
	"bytes"
	"cmp"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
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
	"github.com/yezz123/mendwire/internal/journal"
)

// Protocol is the version of the answers. The page says in its file
// mendwire.json which one it reads.
const Protocol = 2

const (
	maxRuns = 200  // commands with all their details, of this computer and of workflows
	maxLogs = 2000 // messages in one answer, of each of them
)

// Server answers the page.
type Server struct {
	*Source
	// App is the folder with the built page. Empty is the page inside this program.
	App     string
	Version string

	key    string
	cookie string
	app    fs.FS
}

// Start prepares the server for an address, and returns its handler and the path
// that opens it.
func (s *Server) Start(address net.Addr) (handler http.Handler, first string, err error) {
	if s.app = builtIn; s.App != "" {
		folder, err := os.OpenRoot(s.App)
		if err != nil {
			return nil, "", err
		}
		s.app = folder.FS()
		defer func() {
			if handler == nil {
				_ = folder.Close()
			}
		}()
	}
	if err := s.readable(); err != nil {
		return nil, "", err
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
	data, err := fs.ReadFile(s.app, "mendwire.json")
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
	if info, err := fs.Stat(s.app, cmp.Or(name, ".")); err == nil && info.IsDir() {
		name = path.Join(name, "index.html")
	}
	data, err := fs.ReadFile(s.app, name)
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
	data, err := fs.ReadFile(s.app, "404.html")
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
	// Weaknesses are the problems in the projects' own files, as far as anybody
	// knows now. More says that some are left out.
	Weaknesses []Weakness `json:"weaknesses"`
	More       bool       `json:"more_weaknesses"`
	// Missing says which runs on GitHub are not here, and why.
	Missing []string `json:"missing,omitempty"`
}

// Run is a command without its log, and without what Weaknesses has.
type Run struct {
	journal.Run
	Logs       []journal.LogLine  `json:"logs,omitempty"`
	Weaknesses []journal.Weakness `json:"weaknesses,omitempty"`
	Warnings   int                `json:"warnings"` // messages that are more than information
}

// Usage is what one model did on one day, for one kind of work.
type Usage struct {
	Day   string `json:"day"`
	Model string `json:"model"`
	Kind  string `json:"kind"`
	// GitHub says that it was in a workflow, and not on this computer.
	GitHub bool          `json:"github,omitempty"`
	Works  int           `json:"works"`
	Total  journal.Total `json:"total"`
}

func (s *Server) runs(w http.ResponseWriter) (runs []journal.Run, missing []string, ok bool) {
	runs, missing, err := s.Runs()
	if err != nil {
		http.Error(w, "the journal cannot be read", http.StatusInternalServerError)
		return nil, nil, false
	}
	return runs, missing, true
}

func (s *Server) activity(w http.ResponseWriter, r *http.Request) {
	runs, missing, ok := s.runs(w)
	if !ok {
		return
	}
	summary := Summarize(s.Version, runs, time.Local)
	summary.Missing = missing
	answer(w, r, summary)
}

// Summarize sums up the commands. A day is a day where the person is.
func Summarize(version string, runs []journal.Run, zone *time.Location) Activity {
	summary := Activity{Version: version, Runs: []Run{}, Usage: []Usage{}}
	here, there := 0, 0
	for _, run := range runs {
		same := &here
		if run.Place != nil {
			same = &there
		}
		if *same++; *same <= maxRuns {
			short := Run{Run: run}
			for _, line := range run.Logs {
				if line.Level != "INFO" && line.Level != "DEBUG" {
					short.Warnings++
				}
			}
			summary.Runs = append(summary.Runs, short)
		}
		for _, work := range run.Works {
			summary.add(work, run.Place != nil, zone)
		}
	}
	summary.Weaknesses, summary.More = allWeaknesses(runs)
	slices.SortFunc(summary.Usage, func(a, b Usage) int {
		return cmp.Or(cmp.Compare(a.Day, b.Day), cmp.Compare(a.Model, b.Model), cmp.Compare(a.Kind, b.Kind), where(a)-where(b))
	})
	return summary
}

func where(usage Usage) int {
	if usage.GitHub {
		return 1
	}
	return 0
}

// add counts a piece of work for its model. What helpers with another model did
// counts for that one, but the work itself only once.
func (a *Activity) add(work journal.WorkState, onGitHub bool, zone *time.Location) {
	own := Usage{Day: work.Started.In(zone).Format(time.DateOnly), Model: work.Model, Kind: work.Kind, GitHub: onGitHub, Works: 1, Total: work.Total}
	for _, agent := range work.Agents {
		if agent.Model != "" && agent.Model != work.Model {
			a.count(Usage{Day: own.Day, Model: agent.Model, Kind: work.Kind, GitHub: onGitHub, Total: agent.Total})
			own.Total.Subtract(agent.Total)
		}
	}
	a.count(own)
}

func (a *Activity) count(more Usage) {
	index := slices.IndexFunc(a.Usage, func(u Usage) bool {
		return u.Day == more.Day && u.Model == more.Model && u.Kind == more.Kind && u.GitHub == more.GitHub
	})
	if index < 0 {
		a.Usage = append(a.Usage, more)
		return
	}
	a.Usage[index].Works += more.Works
	a.Usage[index].Total.Add(more.Total)
}

func (s *Server) run(w http.ResponseWriter, r *http.Request) {
	runs, _, ok := s.runs(w)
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

func (s *Server) logs(w http.ResponseWriter, r *http.Request) {
	runs, _, ok := s.runs(w)
	if !ok {
		return
	}
	answer(w, r, Lines(runs))
}

// anew says whether a person wants an answer that is not an old one.
func anew(r *http.Request) bool { return r.URL.Query().Has("fresh") }

func (s *Server) showAccess(w http.ResponseWriter, r *http.Request) {
	answer(w, r, s.Items(r.Context(), anew(r)))
}

func (s *Server) showHub(w http.ResponseWriter, r *http.Request) {
	answer(w, r, s.OnGitHub(r.Context(), anew(r)))
}

func (s *Server) blockers(w http.ResponseWriter, r *http.Request) {
	runs, _, ok := s.runs(w)
	if !ok {
		return
	}
	var items []access.Item
	var hub Hub
	var asked sync.WaitGroup
	asked.Go(func() { items = s.Items(r.Context(), anew(r)) })
	asked.Go(func() { hub = s.OnGitHub(r.Context(), anew(r)) })
	asked.Wait()
	answer(w, r, Blockers(runs, items, hub, time.Now()))
}
