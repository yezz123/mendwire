// Package githubtest is a small in-memory GitHub for tests.
package githubtest

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/httpx"
)

// Token is the only token the server accepts.
const Token = "test-token"

// Server holds the state of one repository, whatever name it is asked for.
type Server struct {
	mu  sync.Mutex
	url string

	// Private is the visibility of the repository.
	Private bool
	// Branches holds the commit of each branch.
	Branches map[string]string
	Commits  map[string]Commit
	Issues   []*Issue
	// Strangers are users that GitHub does not let anyone assign.
	Strangers []string
	Pulls     []*github.PullRequest
	// PullComments holds comments on pull requests, by number.
	PullComments map[int][]string
	// NoDrafts refuses draft pull requests, as free private repositories do.
	NoDrafts bool
	// Runs, Jobs and Logs are GitHub Actions: runs by commit, jobs by run and
	// logs by job. A job without a log answers as when the token may not read it.
	Runs map[string][]github.WorkflowRun
	Jobs map[int64][]github.Job
	Logs map[int64]string
	// Writes counts the requests that ask for a change.
	Writes int
}

// Commit is a commit made through the API.
type Commit struct {
	Parent, Message string
	Files           map[string]string
	Deleted         []string
}

// Issue is an issue with its labels.
type Issue struct {
	github.Issue
	Names     []string
	Assignees []string
	Comments  []github.Comment
}

// New starts a server that stops with the test.
func New(t *testing.T) *Server {
	t.Helper()
	server := &Server{
		Private: true, Branches: map[string]string{}, Commits: map[string]Commit{}, PullComments: map[int][]string{},
		Runs: map[string][]github.WorkflowRun{}, Jobs: map[int64][]github.Job{}, Logs: map[int64]string{},
	}
	listener := httptest.NewServer(http.HandlerFunc(server.serve))
	t.Cleanup(listener.Close)
	server.url = listener.URL
	return server
}

// Client returns a client for the server.
func (s *Server) Client() *github.Client { return github.New(httpx.New("test"), s.url, Token) }

// URL returns the server's address.
func (s *Server) URL() string { return s.url }

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer "+Token {
		http.Error(w, `{"message":"Bad credentials"}`, http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodGet {
		s.Writes++
	}
	if r.URL.Path == "/graphql" {
		s.graphql(w, r)
		return
	}
	parts := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/repos/"), "/", 4)
	if len(parts) == 2 {
		reply(w, http.StatusOK, github.Repository{FullName: parts[0] + "/" + parts[1], DefaultBranch: "main", Private: s.Private})
		return
	}
	rest := ""
	if len(parts) == 4 {
		rest = parts[3]
	}
	switch parts[2] {
	case "git":
		s.refs(w, r, rest)
	case "pulls":
		s.pulls(w, r, rest)
	case "issues":
		s.issues(w, r, rest)
	case "actions":
		s.actions(w, r, rest)
	case "labels":
		reply(w, http.StatusCreated, struct{}{})
	default:
		http.NotFound(w, r)
	}
}

func reply(w http.ResponseWriter, code int, value any) {
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(value)
}

func refuse(w http.ResponseWriter, message string) {
	reply(w, http.StatusUnprocessableEntity, map[string]string{"message": message})
}

func (s *Server) refs(w http.ResponseWriter, r *http.Request, rest string) {
	var body struct{ Ref, SHA string }
	_ = json.NewDecoder(r.Body).Decode(&body)
	branch := strings.TrimPrefix(rest, "refs/heads/")
	switch r.Method {
	case http.MethodPost:
		branch = strings.TrimPrefix(body.Ref, "refs/heads/")
		if _, exists := s.Branches[branch]; exists {
			refuse(w, "Reference already exists")
			return
		}
		s.Branches[branch] = body.SHA
		reply(w, http.StatusCreated, struct{}{})
	case http.MethodPatch:
		if _, exists := s.Branches[branch]; !exists {
			refuse(w, "Reference does not exist")
			return
		}
		s.Branches[branch] = body.SHA
		for _, pull := range s.Pulls {
			if pull.Head.Ref == branch && pull.State == "open" {
				pull.Head.SHA = body.SHA
			}
		}
		reply(w, http.StatusOK, struct{}{})
	case http.MethodDelete:
		delete(s.Branches, branch)
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) actions(w http.ResponseWriter, r *http.Request, rest string) {
	parts := strings.Split(rest, "/")
	if rest == "runs" {
		reply(w, http.StatusOK, map[string]any{"workflow_runs": s.Runs[r.URL.Query().Get("head_sha")]})
		return
	}
	id, _ := strconv.ParseInt(parts[1], 10, 64)
	if parts[0] == "runs" {
		reply(w, http.StatusOK, map[string]any{"jobs": s.Jobs[id]})
		return
	}
	log, known := s.Logs[id]
	if !known {
		http.Error(w, `{"message":"Must have admin rights to Repository."}`, http.StatusForbidden)
		return
	}
	_, _ = w.Write([]byte(log))
}

// graphql makes a commit, or changes whether a pull request is a draft.
func (s *Server) graphql(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Query     string
		Variables struct {
			Input struct {
				PullRequestID   string `json:"pullRequestId"`
				Branch          struct{ BranchName string }
				ExpectedHeadOid string
				Message         struct{ Headline, Body string }
				FileChanges     struct {
					Additions []struct{ Path, Contents string }
					Deletions []struct{ Path string }
				}
			}
		}
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	input := body.Variables.Input
	if draft := strings.Contains(body.Query, "convertPullRequestToDraft"); draft || strings.Contains(body.Query, "markPullRequestReadyForReview") {
		if draft && s.NoDrafts {
			reply(w, http.StatusOK, map[string]any{"errors": []map[string]string{{"message": "Draft pull requests are not supported in this repository."}}})
			return
		}
		for _, pull := range s.Pulls {
			if pull.NodeID == input.PullRequestID {
				pull.Draft = draft
			}
		}
		reply(w, http.StatusOK, map[string]any{"data": struct{}{}})
		return
	}
	if s.Branches[input.Branch.BranchName] != input.ExpectedHeadOid {
		reply(w, http.StatusOK, map[string]any{"errors": []map[string]string{{"message": "Expected branch to point to another commit"}}})
		return
	}
	made := Commit{Parent: input.ExpectedHeadOid, Message: input.Message.Headline + "\n\n" + input.Message.Body, Files: map[string]string{}}
	for _, file := range input.FileChanges.Additions {
		data, _ := base64.StdEncoding.DecodeString(file.Contents)
		made.Files[file.Path] = string(data)
	}
	for _, file := range input.FileChanges.Deletions {
		made.Deleted = append(made.Deleted, file.Path)
	}
	id := fmt.Sprintf("%040d", len(s.Commits)+1)
	s.Commits[id] = made
	s.Branches[input.Branch.BranchName] = id
	reply(w, http.StatusOK, map[string]any{"data": map[string]any{"createCommitOnBranch": map[string]any{"commit": map[string]string{"oid": id}}}})
}

func (s *Server) pulls(w http.ResponseWriter, r *http.Request, rest string) {
	var body struct {
		Title, Body, Head string
		Draft             bool
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	switch r.Method {
	case http.MethodGet:
		if number, err := strconv.Atoi(rest); err == nil {
			reply(w, http.StatusOK, s.Pulls[number-1])
			return
		}
		_, branch, _ := strings.Cut(r.URL.Query().Get("head"), ":")
		found := []*github.PullRequest{}
		for _, pull := range slices.Backward(s.Pulls) {
			if pull.Head.Ref == branch {
				found = append(found, pull)
			}
		}
		reply(w, http.StatusOK, found)
	case http.MethodPost:
		if body.Draft && s.NoDrafts {
			refuse(w, "Draft pull requests are not supported in this repository.")
			return
		}
		number := len(s.Pulls) + 1
		pull := &github.PullRequest{Number: number, NodeID: fmt.Sprintf("PR_%d", number), Title: body.Title, Body: body.Body, State: "open", Draft: body.Draft, URL: fmt.Sprintf("https://github.test/pull/%d", number)}
		pull.Head.Ref, pull.Head.SHA = body.Head, s.Branches[body.Head]
		s.Pulls = append(s.Pulls, pull)
		reply(w, http.StatusCreated, pull)
	case http.MethodPatch:
		number, _ := strconv.Atoi(rest)
		s.Pulls[number-1].Title, s.Pulls[number-1].Body = body.Title, body.Body
		reply(w, http.StatusOK, s.Pulls[number-1])
	}
}

func (s *Server) issues(w http.ResponseWriter, r *http.Request, rest string) {
	var body struct {
		Title, Body, State string
		Labels             []string
		Assignees          []string
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	if id, found := strings.CutPrefix(rest, "comments/"); found {
		number, _ := strconv.Atoi(id)
		for _, issue := range s.Issues {
			for i := range issue.Comments {
				if issue.Comments[i].ID == int64(number) {
					issue.Comments[i].Body = body.Body
				}
			}
		}
		reply(w, http.StatusOK, struct{}{})
		return
	}
	if id, below, found := strings.Cut(rest, "/"); found {
		number, _ := strconv.Atoi(id)
		if number > len(s.Issues) { // GitHub numbers pull requests like issues
			s.PullComments[number] = append(s.PullComments[number], body.Body)
			reply(w, http.StatusCreated, github.Comment{Body: body.Body})
			return
		}
		if below == "assignees" {
			s.assign(w, s.Issues[number-1], body.Assignees)
			return
		}
		s.underIssue(w, r, s.Issues[number-1], below, body.Body)
		return
	}
	switch r.Method {
	case http.MethodGet:
		if number, err := strconv.Atoi(rest); err == nil {
			if number > len(s.Issues) {
				http.NotFound(w, r)
				return
			}
			reply(w, http.StatusOK, s.Issues[number-1].Issue)
			return
		}
		found := []github.Issue{}
		for _, issue := range s.Issues {
			if slices.Contains(issue.Names, r.URL.Query().Get("labels")) {
				found = append(found, issue.Issue)
			}
		}
		reply(w, http.StatusOK, found)
	case http.MethodPost:
		number := len(s.Issues) + 1
		issue := &Issue{Names: body.Labels, Number: number, Title: body.Title, Body: body.Body, State: "open", URL: fmt.Sprintf("https://github.test/issues/%d", number)}
		s.Issues = append(s.Issues, issue)
		reply(w, http.StatusCreated, issue.Issue)
	case http.MethodPatch:
		number, _ := strconv.Atoi(rest)
		issue := s.Issues[number-1]
		if body.Title != "" {
			issue.Title = body.Title
		}
		if body.Body != "" {
			issue.Body = body.Body
		}
		if body.State != "" {
			issue.State = body.State
			closed := time.Now().UTC()
			issue.ClosedAt = &closed
			if body.State == "open" {
				issue.ClosedAt = nil
			}
		}
		reply(w, http.StatusOK, issue.Issue)
	}
}

func (s *Server) assign(w http.ResponseWriter, issue *Issue, users []string) {
	assigned := []map[string]string{}
	for _, user := range users {
		if !slices.Contains(s.Strangers, user) && !slices.Contains(issue.Assignees, user) {
			issue.Assignees = append(issue.Assignees, user)
		}
	}
	for _, user := range issue.Assignees {
		assigned = append(assigned, map[string]string{"login": user})
	}
	reply(w, http.StatusCreated, map[string]any{"assignees": assigned})
}

func (s *Server) underIssue(w http.ResponseWriter, r *http.Request, issue *Issue, below, text string) {
	label, isLabel := strings.CutPrefix(below, "labels/")
	switch {
	case isLabel && slices.Contains(issue.Names, label):
		issue.Names = slices.DeleteFunc(issue.Names, func(name string) bool { return name == label })
		reply(w, http.StatusOK, issue.Names)
	case below == "comments" && r.Method == http.MethodGet:
		reply(w, http.StatusOK, append([]github.Comment{}, issue.Comments...))
	case below == "comments":
		id := issue.Number*1000 + len(issue.Comments)
		issue.Comments = append(issue.Comments, github.Comment{ID: int64(id), Body: text, URL: fmt.Sprintf("%s#comment-%d", issue.URL, id)})
		reply(w, http.StatusCreated, issue.Comments[len(issue.Comments)-1])
	default:
		http.NotFound(w, r)
	}
}
