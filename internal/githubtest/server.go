// Package githubtest is a small in-memory GitHub for tests.
package githubtest

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/httpx"
)

// Token is the only token the server accepts.
const Token = "test-token"

// The longest title and the longest text that an issue, a pull request or a
// comment may have, in characters.
const (
	maxTitle = 256
	maxText  = 65_536
)

// Server holds the state of one repository, whatever name it is asked for.
type Server struct {
	mu     sync.Mutex
	url    string
	labels []string

	// Private is the visibility of the repository.
	Private bool
	// Branches holds the commit of each branch.
	Branches map[string]string
	Commits  map[string]Commit
	// Compared holds what changed between two commits, by "first...second".
	Compared map[string]Comparison
	Issues   []*Issue
	// Strangers are users without access to the repository.
	Strangers []string
	// Writers are the users who may change the code. Nobody else can.
	Writers []string
	Pulls   []*github.PullRequest
	// Bases holds the branch that each new pull request goes into, by number.
	Bases map[int]string
	// PullComments holds comments on pull requests, by number, and Closers the
	// accounts that closed them last.
	PullComments map[int][]github.Comment
	Closers      map[int]github.User
	// Reviews, LineComments and ChangedFiles belong to pull requests, by number.
	Reviews      map[int][]github.Review
	LineComments map[int][]github.LineComment
	ChangedFiles map[int][]github.ChangedFile
	lastComment  int64
	// NoDrafts refuses draft pull requests, as free private repositories do.
	NoDrafts bool
	// Runs, Jobs and Logs are GitHub Actions: runs by commit, jobs by run and
	// logs by job. A job without a log answers as when the token may not read it.
	Runs map[string][]github.WorkflowRun
	Jobs map[int64][]github.Job
	Logs map[int64]string
	// Artifacts are those that workflows kept, and Archives what is in them.
	Artifacts []github.Artifact
	Archives  map[int64][]byte
	// Refuse picks requests that fail, without an effect.
	Refuse func(*http.Request) bool
	// Writes counts the requests that ask for a change.
	Writes int
}

// New starts a server that stops with the test.
func New(t *testing.T) *Server {
	t.Helper()
	server := &Server{
		Private: true, Branches: map[string]string{}, Commits: map[string]Commit{}, Compared: map[string]Comparison{}, Bases: map[int]string{}, PullComments: map[int][]github.Comment{}, Closers: map[int]github.User{},
		Reviews: map[int][]github.Review{}, LineComments: map[int][]github.LineComment{}, ChangedFiles: map[int][]github.ChangedFile{},
		Runs: map[string][]github.WorkflowRun{}, Jobs: map[int64][]github.Job{}, Logs: map[int64]string{},
		Archives: map[int64][]byte{},
	}
	listener := httptest.NewServer(server.guard(server.routes()))
	t.Cleanup(listener.Close)
	server.url = listener.URL
	return server
}

// Client returns a client for the server.
func (s *Server) Client() *github.Client { return github.New(httpx.New("test"), s.url, Token) }

// URL returns the server's address.
func (s *Server) URL() string { return s.url }

// guard asks for the token, counts the writes, and lets one request in at a time.
func (s *Server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer "+Token {
			refuse(w, http.StatusUnauthorized, "Bad credentials")
			return
		}
		if r.Method != http.MethodGet {
			s.Writes++
		}
		if s.Refuse != nil && s.Refuse(r) {
			refuse(w, http.StatusForbidden, "Resource not accessible by personal access token")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /user", func(w http.ResponseWriter, _ *http.Request) { reply(w, http.StatusOK, github.User{Login: "ana"}) })
	mux.HandleFunc("GET /repos/{owner}/{name}", s.repository)
	mux.HandleFunc("GET /repos/{owner}/{name}/assignees/{user}", s.canAssign)

	mux.HandleFunc("GET /repos/{owner}/{name}/issues", s.listIssues)
	mux.HandleFunc("POST /repos/{owner}/{name}/issues", s.createIssue)
	mux.HandleFunc("GET /repos/{owner}/{name}/issues/{number}", s.showIssue)
	mux.HandleFunc("PATCH /repos/{owner}/{name}/issues/{number}", s.changeIssue)
	mux.HandleFunc("POST /repos/{owner}/{name}/issues/{number}/assignees", s.assign)
	mux.HandleFunc("DELETE /repos/{owner}/{name}/issues/{number}/labels/{label}", s.removeLabel)
	mux.HandleFunc("GET /repos/{owner}/{name}/issues/{number}/comments", s.listComments)
	mux.HandleFunc("POST /repos/{owner}/{name}/issues/{number}/comments", s.createComment)
	mux.HandleFunc("GET /repos/{owner}/{name}/issues/comments", s.recentComments)
	mux.HandleFunc("PATCH /repos/{owner}/{name}/issues/comments/{id}", s.changeComment)
	mux.HandleFunc("GET /repos/{owner}/{name}/collaborators/{user}/permission", s.permission)
	mux.HandleFunc("GET /repos/{owner}/{name}/issues/{number}/events", s.listEvents)
	mux.HandleFunc("POST /repos/{owner}/{name}/labels", s.createLabel)

	mux.HandleFunc("GET /repos/{owner}/{name}/pulls", s.listPulls)
	mux.HandleFunc("POST /repos/{owner}/{name}/pulls", s.createPull)
	mux.HandleFunc("GET /repos/{owner}/{name}/pulls/{number}", s.showPull)
	mux.HandleFunc("PATCH /repos/{owner}/{name}/pulls/{number}", s.changePull)
	mux.HandleFunc("GET /repos/{owner}/{name}/pulls/{number}/reviews", about(s, s.Reviews))
	mux.HandleFunc("GET /repos/{owner}/{name}/pulls/{number}/comments", about(s, s.LineComments))
	mux.HandleFunc("GET /repos/{owner}/{name}/pulls/{number}/files", about(s, s.ChangedFiles))

	// The name of a branch may have slashes.
	mux.HandleFunc("GET /repos/{owner}/{name}/git/ref/heads/{branch...}", s.branch)
	mux.HandleFunc("POST /repos/{owner}/{name}/git/refs", s.createBranch)
	mux.HandleFunc("PATCH /repos/{owner}/{name}/git/refs/heads/{branch...}", s.moveBranch)
	mux.HandleFunc("DELETE /repos/{owner}/{name}/git/refs/heads/{branch...}", s.deleteBranch)

	mux.HandleFunc("GET /repos/{owner}/{name}/commits", s.listCommits)
	mux.HandleFunc("GET /repos/{owner}/{name}/compare/{range}", s.compare)

	mux.HandleFunc("GET /repos/{owner}/{name}/actions/runs", s.listRuns)
	mux.HandleFunc("GET /repos/{owner}/{name}/actions/runs/{id}/jobs", s.listJobs)
	mux.HandleFunc("GET /repos/{owner}/{name}/actions/jobs/{id}/logs", s.showLog)
	mux.HandleFunc("GET /repos/{owner}/{name}/actions/artifacts", s.listArtifacts)
	mux.HandleFunc("GET /repos/{owner}/{name}/actions/artifacts/{id}/zip", s.showArchive)

	mux.HandleFunc("POST /graphql", s.graphql)
	return mux
}

func (s *Server) repository(w http.ResponseWriter, r *http.Request) {
	found := github.Repository{FullName: r.PathValue("owner") + "/" + r.PathValue("name"), Private: s.Private, HasIssues: true}
	found.Permissions.Push = true
	reply(w, http.StatusOK, found)
}

// mutation is the input of a change that GitHub only makes through GraphQL.
type mutation struct {
	PullRequestID   string
	Branch          struct{ BranchName string }
	ExpectedHeadOid string
	Message         struct{ Headline, Body string }
	FileChanges     struct {
		Additions []struct{ Path, Contents string }
		Deletions []struct{ Path string }
	}
}

func (s *Server) graphql(w http.ResponseWriter, r *http.Request) {
	request := decode[struct {
		Query     string
		Variables struct{ Input mutation }
	}](r)
	input := request.Variables.Input
	switch {
	case strings.Contains(request.Query, "createCommitOnBranch"):
		s.createCommit(w, input)
	case strings.Contains(request.Query, "convertPullRequestToDraft"):
		s.setDraft(w, input.PullRequestID, true)
	case strings.Contains(request.Query, "markPullRequestReadyForReview"):
		s.setDraft(w, input.PullRequestID, false)
	default:
		fail(w, "The test server does not know this mutation")
	}
}

// decode reads what a request sends. Fields that it leaves out stay empty.
func decode[T any](r *http.Request) T {
	var sent T
	_ = json.NewDecoder(r.Body).Decode(&sent)
	return sent
}

// find returns the entry with the number in the path. When there is none, it
// says so to the client and returns nil.
func find[T any](w http.ResponseWriter, r *http.Request, entries []*T) *T {
	number, err := strconv.Atoi(r.PathValue("number"))
	if err != nil || number < 1 || number > len(entries) {
		refuse(w, http.StatusNotFound, "Not Found")
		return nil
	}
	return entries[number-1]
}

// pageSize is 30 when a request names no number, and never more than 100.
func pageSize(r *http.Request) int { return min(positive(r, "per_page", 30), 100) }

// page cuts out the part of a list that a request asks for. A header names the
// next part, by its number and by the place where it starts.
func page[T any](w http.ResponseWriter, r *http.Request, all []T) []T {
	size, number := pageSize(r), min(positive(r, "page", 1), len(all)+1)
	start := min(positive(r, "after", (number-1)*size), len(all))
	end := min(start+size, len(all))
	if end < len(all) {
		next := r.URL.Query()
		next.Set("page", strconv.Itoa(number+1))
		next.Set("after", strconv.Itoa(end))
		w.Header().Set("Link", fmt.Sprintf(`<https://github.test%s?%s>; rel="next"`, r.URL.Path, next.Encode()))
	}
	return append([]T{}, all[start:end]...)
}

// positive reads a number from the query.
func positive(r *http.Request, name string, otherwise int) int {
	number, err := strconv.Atoi(r.URL.Query().Get(name))
	if err != nil || number < 1 {
		return otherwise
	}
	return number
}

func reply(w http.ResponseWriter, code int, value any) {
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(value)
}

func refuse(w http.ResponseWriter, code int, message string) {
	reply(w, code, map[string]string{"message": message})
}

// tooLong refuses a title or a text that GitHub refuses, and reports whether it
// did.
func tooLong(w http.ResponseWriter, title, text string) bool {
	field, limit := "body", maxText
	switch {
	case utf8.RuneCountInString(title) > maxTitle:
		field, limit = "title", maxTitle
	case utf8.RuneCountInString(text) <= maxText:
		return false
	}
	invalid(w, problem{"Issue", field, "custom", fmt.Sprintf("%s is too long (maximum is %d characters)", field, limit)})
	return true
}

// problem is what is wrong with one field of a request.
type problem struct {
	Resource string `json:"resource"`
	Field    string `json:"field"`
	Code     string `json:"code"`
	Message  string `json:"message,omitempty"`
}

func invalid(w http.ResponseWriter, found problem) {
	reply(w, http.StatusUnprocessableEntity, map[string]any{"message": "Validation Failed", "errors": []problem{found}})
}

// fail answers a GraphQL request, whose status is 200 even when it fails.
func fail(w http.ResponseWriter, message string) {
	reply(w, http.StatusOK, map[string]any{"errors": []map[string]string{{"message": message}}})
}
