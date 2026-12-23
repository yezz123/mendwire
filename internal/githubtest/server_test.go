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
	}{
		{"", 1, 30},
		{"?page=2", 31, 60},
		{"?per_page=100", 1, 100},
		{"?per_page=101", 1, 100},
		{"?per_page=100&page=3", 201, 250},
		{"?per_page=0&page=0", 1, 30},
		{"?per_page=x&page=-1", 1, 30},
	}
	for _, tt := range tests {
		got := page(httptest.NewRequest(http.MethodGet, "/"+tt.query, http.NoBody), all)
		if !slices.Equal(got, all[tt.first-1:tt.last]) {
			t.Errorf("%q gives %v", tt.query, got)
		}
	}
	for _, query := range []string{"?per_page=100&page=4", "?per_page=100&page=9223372036854775807"} {
		if got := page(httptest.NewRequest(http.MethodGet, "/"+query, http.NoBody), all); got == nil || len(got) != 0 {
			t.Errorf("%q gives %v", query, got)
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
		server.Issues = append(server.Issues, &Issue{Number: i + 1, Names: []string{"bug"}})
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

func TestALabelIsCreatedOnce(t *testing.T) {
	t.Parallel()
	server := New(t)
	create := func(name string) error {
		_, err := httpx.New("test").JSON(t.Context(), httpx.Request{
			Method: http.MethodPost, URL: server.URL() + "/repos/" + repository + "/labels",
			Header: http.Header{"Authorization": {"Bearer " + Token}}, Body: map[string]string{"name": name},
		}, nil)
		return err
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
