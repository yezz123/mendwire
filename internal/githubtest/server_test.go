package githubtest

import (
	"net/http"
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
