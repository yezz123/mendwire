package githubtest

import (
	"cmp"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/yezz123/mendwire/internal/github"
)

// Issue is an issue with its labels.
type Issue struct {
	github.Issue
	Names     []string
	Assignees []string
	Comments  []github.Comment

	changed int // grows with every change
}

// listIssues returns the newest issues first, or those that changed last. Only
// the first 1,000 have page numbers, as on GitHub.
func (s *Server) listIssues(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	if !query.Has("after") && positive(r, "page", 1) > 1000/pageSize(r) {
		refuse(w, http.StatusUnprocessableEntity, "Pagination with the page parameter is not supported for large datasets, please use cursor based pagination (after/before)")
		return
	}
	state := cmp.Or(query.Get("state"), "open")
	found := []*Issue{}
	for _, issue := range slices.Backward(s.Issues) {
		if slices.Contains(issue.Names, query.Get("labels")) && (state == "all" || state == issue.State) {
			found = append(found, issue)
		}
	}
	if query.Get("sort") == "updated" {
		slices.SortStableFunc(found, func(a, b *Issue) int { return cmp.Compare(b.changed, a.changed) })
	}
	reply(w, http.StatusOK, page(w, r, found))
}

func (s *Server) createIssue(w http.ResponseWriter, r *http.Request) {
	sent := decode[struct {
		Title, Body string
		Labels      []string
	}](r)
	if tooLong(w, sent.Title, sent.Body) {
		return
	}
	number := len(s.Issues) + 1
	issue := &Issue{
		Number: number, URL: fmt.Sprintf("https://github.test/issues/%d", number),
		Title: sent.Title, Body: sent.Body, Names: sent.Labels, State: "open", changed: s.Writes,
	}
	s.Issues = append(s.Issues, issue)
	reply(w, http.StatusCreated, issue.Issue)
}

func (s *Server) showIssue(w http.ResponseWriter, r *http.Request) {
	if issue := find(w, r, s.Issues); issue != nil {
		shown := issue.Issue
		for _, name := range issue.Names {
			shown.Labels = append(shown.Labels, github.Label{Name: name})
		}
		reply(w, http.StatusOK, shown)
	}
}

func (s *Server) changeIssue(w http.ResponseWriter, r *http.Request) {
	issue := find(w, r, s.Issues)
	if issue == nil {
		return
	}
	sent := decode[struct{ Title, Body, State string }](r)
	if tooLong(w, sent.Title, sent.Body) {
		return
	}
	issue.changed = s.Writes
	if sent.Title != "" {
		issue.Title = sent.Title
	}
	if sent.Body != "" {
		issue.Body = sent.Body
	}
	switch sent.State {
	case "closed":
		now := time.Now().UTC()
		issue.State, issue.ClosedAt = sent.State, &now
	case "open":
		issue.State, issue.ClosedAt = sent.State, nil
	}
	reply(w, http.StatusOK, issue.Issue)
}

func (s *Server) canAssign(w http.ResponseWriter, r *http.Request) {
	if slices.Contains(s.Strangers, r.PathValue("user")) {
		refuse(w, http.StatusNotFound, "Not Found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// assign leaves out strangers without an error, as GitHub does.
func (s *Server) assign(w http.ResponseWriter, r *http.Request) {
	issue := find(w, r, s.Issues)
	if issue == nil {
		return
	}
	for _, user := range decode[struct{ Assignees []string }](r).Assignees {
		if !slices.Contains(s.Strangers, user) && !slices.Contains(issue.Assignees, user) {
			issue.Assignees = append(issue.Assignees, user)
		}
	}
	reply(w, http.StatusCreated, issue.Issue)
}

func (s *Server) createLabel(w http.ResponseWriter, r *http.Request) {
	name := decode[struct{ Name string }](r).Name
	if slices.Contains(s.labels, name) {
		invalid(w, problem{Resource: "Label", Field: "name", Code: "already_exists"})
		return
	}
	s.labels = append(s.labels, name)
	reply(w, http.StatusCreated, struct{}{})
}

func (s *Server) removeLabel(w http.ResponseWriter, r *http.Request) {
	issue := find(w, r, s.Issues)
	if issue == nil {
		return
	}
	index := slices.Index(issue.Names, r.PathValue("label"))
	if index < 0 {
		refuse(w, http.StatusNotFound, "Label does not exist")
		return
	}
	issue.Names = slices.Delete(issue.Names, index, index+1)
	reply(w, http.StatusOK, issue.Names)
}

func (s *Server) listComments(w http.ResponseWriter, r *http.Request) {
	if number, _ := strconv.Atoi(r.PathValue("number")); number > len(s.Issues) {
		since, _ := time.Parse(time.RFC3339, r.URL.Query().Get("since"))
		young := slices.DeleteFunc(slices.Clone(s.PullComments[number]), func(comment github.Comment) bool { return comment.CreatedAt.Before(since) })
		reply(w, http.StatusOK, page(w, r, young))
		return
	}
	if issue := find(w, r, s.Issues); issue != nil {
		reply(w, http.StatusOK, page(w, r, issue.Comments))
	}
}

// recentComments returns the comments of all issues and pull requests, those that changed
// last first.
func (s *Server) recentComments(w http.ResponseWriter, r *http.Request) {
	since, _ := time.Parse(time.RFC3339, r.URL.Query().Get("since"))
	found := []github.Comment{}
	add := func(number int, comments []github.Comment) {
		for _, comment := range comments {
			if comment.UpdatedAt.IsZero() {
				comment.UpdatedAt = comment.CreatedAt
			}
			if comment.UpdatedAt.Before(since) {
				continue
			}
			comment.IssueURL = fmt.Sprintf("%s/repos/%s/%s/issues/%d", s.url, r.PathValue("owner"), r.PathValue("name"), number)
			comment.URL = fmt.Sprintf("https://github.test/issues/%d#issuecomment-%d", number, comment.ID)
			found = append(found, comment)
		}
	}
	for _, issue := range s.Issues {
		add(issue.Number, issue.Comments)
	}
	for number, comments := range s.PullComments {
		add(number, comments)
	}
	slices.SortStableFunc(found, func(a, b github.Comment) int { return b.UpdatedAt.Compare(a.UpdatedAt) })
	reply(w, http.StatusOK, page(w, r, found))
}

// permission says what a user may do. In a public repository, that is "read" for
// everybody.
func (s *Server) permission(w http.ResponseWriter, r *http.Request) {
	permission := "read"
	if slices.Contains(s.Writers, r.PathValue("user")) {
		permission = "write"
	}
	reply(w, http.StatusOK, map[string]string{"permission": permission})
}

// createComment also writes on pull requests, which GitHub numbers like issues.
// Here, a number above the last issue is one, as for listComments.
func (s *Server) createComment(w http.ResponseWriter, r *http.Request) {
	text := decode[struct{ Body string }](r).Body
	if tooLong(w, "", text) {
		return
	}
	if number, _ := strconv.Atoi(r.PathValue("number")); number > len(s.Issues) {
		comment := github.Comment{Body: text, Association: "NONE", User: github.User{Type: "Bot"}}
		s.PullComments[number] = append(s.PullComments[number], comment)
		reply(w, http.StatusCreated, comment)
		return
	}
	issue := find(w, r, s.Issues)
	if issue == nil {
		return
	}
	comment := github.Comment{ID: int64(issue.Number*1000 + len(issue.Comments)), Body: text, Association: "NONE"}
	comment.User.Type = "Bot" // the token belongs to an app
	issue.Comments = append(issue.Comments, comment)
	reply(w, http.StatusCreated, comment)
}

func (s *Server) changeComment(w http.ResponseWriter, r *http.Request) {
	text := decode[struct{ Body string }](r).Body
	if tooLong(w, "", text) {
		return
	}
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	for _, issue := range s.Issues {
		index := slices.IndexFunc(issue.Comments, func(c github.Comment) bool { return c.ID == id })
		if index >= 0 {
			issue.Comments[index].Body = text
			reply(w, http.StatusOK, issue.Comments[index])
			return
		}
	}
	refuse(w, http.StatusNotFound, "Not Found")
}
