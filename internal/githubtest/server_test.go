package githubtest

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/httpx"
)

const repository = "acme/web"

func TestTextsHaveALimit(t *testing.T) {
	t.Parallel()
	server := New(t)
	server.Issues = []*Issue{{Number: 1, Comments: []github.Comment{{ID: 5}}}}
	server.Pulls = []*github.PullRequest{{Number: 1}}
	client, ctx := server.Client(), t.Context()
	tests := map[string]func(text string) error{
		"new issue": func(text string) error {
			_, err := client.CreateIssue(ctx, repository, "Title", text, nil)
			return err
		},
		"issue": func(text string) error {
			return client.UpdateIssue(ctx, repository, 1, github.IssueChange{Body: text})
		},
		"new comment": func(text string) error {
			_, err := client.CreateComment(ctx, repository, 1, text)
			return err
		},
		"comment": func(text string) error { return client.UpdateComment(ctx, repository, 5, text) },
		"comment on a pull request": func(text string) error {
			_, err := client.CreateComment(ctx, repository, 99, text)
			return err
		},
		"new pull request": func(text string) error {
			_, err := client.CreatePullRequest(ctx, repository, github.NewPullRequest{Body: text})
			return err
		},
		"pull request": func(text string) error { return client.UpdatePullRequest(ctx, repository, 1, "Title", text) },
	}
	longest := strings.Repeat("é", 65_536) // GitHub counts characters, not bytes
	for name, write := range tests {
		if err := write(longest); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if err := write(longest + "."); !httpx.HasStatus(err, http.StatusUnprocessableEntity) {
			t.Errorf("%s: a text that is too long gave %v", name, err)
		}
	}
	if len(server.Issues) != 2 || len(server.Pulls) != 2 || len(server.Issues[0].Comments) != 2 || len(server.PullComments[99]) != 1 {
		t.Error("a refused text was saved")
	}
	for _, title := range []string{longest[:2*256], longest[:2*257]} {
		_, err := client.CreateIssue(ctx, repository, title, "", nil)
		if refused := httpx.HasStatus(err, http.StatusUnprocessableEntity); refused != (len(title) > 2*256) {
			t.Errorf("a title with %d characters: %v", len(title)/2, err)
		}
	}
}

func TestPage(t *testing.T) {
	t.Parallel()
	all := make([]int, 250)
	for i := range all {
		all[i] = i + 1
	}
	tests := []struct {
		query       string
		first, last int
		next        string
	}{
		{"", 1, 30, "after=30&page=2"},
		{"?page=2", 31, 60, "after=60&page=3"},
		{"?per_page=100", 1, 100, "after=100&page=2&per_page=100"},
		{"?per_page=101", 1, 100, "after=100&page=2&per_page=101"},
		{"?per_page=100&after=70", 71, 170, "after=170&page=2&per_page=100"},
		{"?per_page=100&page=3", 201, 250, ""},
		{"?per_page=50&page=5", 201, 250, ""},
		{"?per_page=0&page=0", 1, 30, "after=30&page=2&per_page=0"},
		{"?per_page=x&page=-1", 1, 30, "after=30&page=2&per_page=x"},
	}
	for _, tt := range tests {
		w := httptest.NewRecorder()
		if got := page(w, httptest.NewRequest(http.MethodGet, "/"+tt.query, http.NoBody), all); !slices.Equal(got, all[tt.first-1:tt.last]) {
			t.Errorf("%q gives %v", tt.query, got)
		}
		want := ""
		if tt.next != "" {
			want = "<https://github.test/?" + tt.next + `>; rel="next"`
		}
		if got := w.Header().Get("Link"); got != want {
			t.Errorf("%q names %s, want %s", tt.query, got, want)
		}
	}
	for _, query := range []string{"?per_page=100&page=4", "?per_page=100&page=9223372036854775807", "?after=251"} {
		w := httptest.NewRecorder()
		if got := page(w, httptest.NewRequest(http.MethodGet, "/"+query, http.NoBody), all); got == nil || len(got) != 0 || w.Header().Get("Link") != "" {
			t.Errorf("%q gives %v and names %q", query, got, w.Header().Get("Link"))
		}
	}
}

func TestEveryListHasPages(t *testing.T) {
	t.Parallel()
	server := New(t)
	for i := range 201 {
		pull := &github.PullRequest{Number: i + 1}
		pull.Head.Ref = "topic"
		server.Pulls = append(server.Pulls, pull)
		server.Issues = append(server.Issues, &Issue{Number: i + 1, State: "open", Names: []string{"bug"}})
		server.Issues[0].Comments = append(server.Issues[0].Comments, github.Comment{ID: int64(i + 1)})
		server.Runs["head"] = append(server.Runs["head"], github.WorkflowRun{ID: int64(i + 1)})
		server.Jobs[1] = append(server.Jobs[1], github.Job{ID: int64(i + 1)})
	}
	client, ctx := server.Client(), t.Context()

	issues, err := client.Issues(ctx, repository, "bug")
	if err != nil || len(issues) != 201 || issues[0].Number != 201 || issues[200].Number != 1 {
		t.Errorf("%d issues, not the newest first: %v", len(issues), err)
	}
	pulls, err := client.PullRequests(ctx, repository, "topic")
	if err != nil || len(pulls) != 201 || pulls[0].Number != 201 || pulls[200].Number != 1 {
		t.Errorf("%d pull requests, not the newest first: %v", len(pulls), err)
	}
	comments, err := client.Comments(ctx, repository, 1)
	if err != nil || len(comments) != 201 || comments[0].ID != 1 || comments[200].ID != 201 {
		t.Errorf("%d comments, not the oldest first: %v", len(comments), err)
	}
	runs, err := client.WorkflowRuns(ctx, repository, "head")
	if err != nil || len(runs) != 100 {
		t.Errorf("%d runs: %v", len(runs), err)
	}
	jobs, err := client.Jobs(ctx, repository, 1)
	if err != nil || len(jobs) != 100 {
		t.Errorf("%d jobs: %v", len(jobs), err)
	}
}

// send makes a request that the client has no method for.
func send(t *testing.T, server *Server, method, path string, body, out any) error {
	t.Helper()
	_, err := httpx.New("test").JSON(t.Context(), httpx.Request{
		Method: method, URL: server.URL() + "/repos/" + repository + path,
		Header: http.Header{"Authorization": {"Bearer " + Token}}, Body: body,
	}, out)
	return err
}

func TestIssuesAreListedInParts(t *testing.T) {
	t.Parallel()
	server := New(t)
	server.Issues = []*Issue{
		{Number: 1, State: "open", Names: []string{"bug"}},
		{Number: 2, State: "closed", Names: []string{"bug"}},
		{Number: 3, State: "closed", Names: []string{"bug"}},
		{Number: 4, State: "open", Names: []string{"question"}},
	}
	if err := server.Client().UpdateIssue(t.Context(), repository, 2, github.IssueChange{Title: "New"}); err != nil {
		t.Fatal(err)
	}
	for query, want := range map[string][]int{
		"labels=bug":                           {1}, // GitHub leaves out what is closed
		"labels=bug&state=closed":              {3, 2},
		"labels=bug&state=closed&sort=updated": {2, 3},
		"labels=bug&state=all":                 {3, 2, 1},
		"labels=bug&per_page=100&page=10":      {},
		"labels=bug&per_page=100&page=11":      nil,
		"labels=bug&page=34":                   nil,
		"labels=bug&page=34&after=1&state=all": {2, 1},
	} {
		var issues []github.Issue
		err := send(t, server, http.MethodGet, "/issues?"+query, nil, &issues)
		var got []int
		for _, issue := range issues {
			got = append(got, issue.Number)
		}
		if !slices.Equal(got, want) || httpx.HasStatus(err, http.StatusUnprocessableEntity) != (want == nil) {
			t.Errorf("%s gives %v, %v, want %v", query, got, err, want)
		}
	}
}

func TestALabelIsCreatedOnce(t *testing.T) {
	t.Parallel()
	server := New(t)
	create := func(name string) error {
		return send(t, server, http.MethodPost, "/labels", map[string]string{"name": name}, nil)
	}
	if err := create("bug"); err != nil {
		t.Fatal(err)
	}
	if err := create("bug"); !httpx.HasStatus(err, http.StatusUnprocessableEntity) {
		t.Errorf("a label that exists gave %v", err)
	}
	if err := create("idea"); err != nil {
		t.Error(err)
	}
}

func TestATestCanRefuseRequests(t *testing.T) {
	t.Parallel()
	server := New(t)
	server.Refuse = func(r *http.Request) bool { return r.Method == http.MethodPost }
	client := server.Client()
	if _, err := client.CreateIssue(t.Context(), repository, "Title", "Text", nil); !httpx.HasStatus(err, http.StatusForbidden) || len(server.Issues) != 0 {
		t.Errorf("%d issues, error = %v", len(server.Issues), err)
	}
	if _, err := client.Repository(t.Context(), repository); err != nil {
		t.Error(err)
	}
}
