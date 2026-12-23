package github

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/yezz123/mendwire/internal/httpx"
)

const repository = "acme/web"

// serve returns a client for a server with one handler.
func serve(t *testing.T, token string, handler http.HandlerFunc) *Client {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return New(httpx.New("test"), server.URL, token)
}

func answer(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
}

func TestListsReadEveryPage(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		total    int
		requests int32
	}{
		{"nothing", 0, 1},
		{"less than a page", 99, 1},
		{"a full page", 100, 2},
		{"three pages", 201, 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var requests atomic.Int32
			client := serve(t, "", func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				page, _ := strconv.Atoi(r.URL.Query().Get("page"))
				comments := []Comment{}
				for id := 100*(page-1) + 1; id <= min(100*page, tt.total); id++ {
					comments = append(comments, Comment{ID: int64(id)})
				}
				_ = json.NewEncoder(w).Encode(comments)
			})
			got, err := client.Comments(t.Context(), repository, 1)
			if err != nil || len(got) != tt.total || requests.Load() != tt.requests {
				t.Fatalf("%d comments after %d requests: %v", len(got), requests.Load(), err)
			}
			for i, comment := range got {
				if comment.ID != int64(i+1) {
					t.Fatalf("comment %d stands at %d", comment.ID, i)
				}
			}
		})
	}
}

// A list that never ends must not keep a run busy forever.
func TestListsHaveALimit(t *testing.T) {
	t.Parallel()
	var requests atomic.Int32
	full := "[" + strings.Repeat("{},", pageSize-1) + "{}]"
	client := serve(t, "", func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		answer(http.StatusOK, full)(w, r)
	})
	issues, err := client.Issues(t.Context(), repository, "bug")
	if err == nil || !strings.Contains(err.Error(), "/repos/acme/web/issues has more than 20 pages") || len(issues) != 0 {
		t.Errorf("%d issues, error = %v", len(issues), err)
	}
	if requests.Load() != maxPages {
		t.Errorf("%d requests", requests.Load())
	}
}

// GitHub lists only what is open unless a request asks for more. Without the
// closed ones, Mendwire would do again what a person has declined.
func TestListsAskForClosedOnesToo(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		call func(context.Context, *Client) error
		want string
	}{
		{"issues", func(ctx context.Context, c *Client) error {
			_, err := c.Issues(ctx, repository, "bug")
			return err
		}, "/repos/acme/web/issues?labels=bug&page=1&per_page=100&state=all"},
		{"pull requests", func(ctx context.Context, c *Client) error {
			_, err := c.PullRequests(ctx, repository, "mendwire/npm/ui")
			return err
		}, "/repos/acme/web/pulls?direction=desc&head=acme%3Amendwire%2Fnpm%2Fui&page=1&per_page=100&sort=created&state=all"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			client := serve(t, "", func(w http.ResponseWriter, r *http.Request) {
				if r.URL.String() != tt.want {
					t.Errorf("asked for %s, want %s", r.URL, tt.want)
				}
				answer(http.StatusOK, "[]")(w, r)
			})
			if err := tt.call(t.Context(), client); err != nil {
				t.Error(err)
			}
		})
	}
}

func TestIssuesLeavesOutPullRequests(t *testing.T) {
	t.Parallel()
	client := serve(t, "", answer(http.StatusOK, `[{"number":3},{"number":2,"pull_request":{"url":"https://github.test/pull/2"}},{"number":1,"pull_request":null}]`))
	issues, err := client.Issues(t.Context(), repository, "bug")
	if err != nil || len(issues) != 2 || issues[0].Number != 3 || issues[1].Number != 1 {
		t.Errorf("issues = %+v, %v", issues, err)
	}
}

func TestTrustedComments(t *testing.T) {
	t.Parallel()
	for author, want := range map[string]bool{
		`"author_association":"NONE","user":{"login":"github-actions[bot]","type":"Bot"}`: true,
		`"author_association":"OWNER","user":{"login":"kim","type":"User"}`:               true,
		`"author_association":"MEMBER","user":{"login":"kim","type":"User"}`:              true,
		`"author_association":"COLLABORATOR","user":{"login":"kim","type":"User"}`:        true,
		`"author_association":"CONTRIBUTOR","user":{"login":"Bot","type":"User"}`:         false,
		`"author_association":"NONE","user":null`:                                         false, // the account is gone
		`"body":"OWNER"`: false,
	} {
		client := serve(t, "", answer(http.StatusOK, `[{"id":1,`+author+`}]`))
		comments, err := client.Comments(t.Context(), repository, 1)
		if err != nil || len(comments) != 1 || comments[0].Trusted() != want {
			t.Errorf("%s: %+v, %v", author, comments, err)
		}
	}
}

// GitHub is sometimes down for a moment, or makes a change and says that it
// failed. Making the same change again does no harm, but a second comment does.
func TestOnlySafeRequestsAreRepeated(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		call     func(context.Context, *Client) error
		requests int32
	}{
		{"change a pull request", func(ctx context.Context, c *Client) error {
			return c.UpdatePullRequest(ctx, repository, 1, "Title", "Text")
		}, 2},
		{"move a branch", func(ctx context.Context, c *Client) error { return c.MoveBranch(ctx, repository, "topic", "abc") }, 2},
		{"delete a branch", func(ctx context.Context, c *Client) error { return c.DeleteBranch(ctx, repository, "topic") }, 2},
		{"create a branch", func(ctx context.Context, c *Client) error { return c.CreateBranch(ctx, repository, "topic", "abc") }, 1},
		{"write a comment", func(ctx context.Context, c *Client) error {
			_, err := c.CreateComment(ctx, repository, 1, "Text")
			return err
		}, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var requests atomic.Int32
			client := serve(t, "", func(w http.ResponseWriter, r *http.Request) {
				if requests.Add(1) == 1 {
					w.Header().Set("Retry-After", "0")
					answer(http.StatusBadGateway, "")(w, r)
				}
			})
			err := tt.call(t.Context(), client)
			if requests.Load() != tt.requests || httpx.HasStatus(err, http.StatusBadGateway) != (tt.requests == 1) {
				t.Errorf("%d requests, error = %v", requests.Load(), err)
			}
		})
	}
}

func TestRateLimits(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, token, remaining, want string
	}{
		{"without a token", "", "0", "GitHub's limit for anonymous requests is used up; set GITHUB_TOKEN: "},
		{"with a token", "secret", "0", "GitHub's rate limit is used up: "},
		{"refused for another reason", "secret", "7", "GET "},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			client := serve(t, tt.token, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("X-RateLimit-Remaining", tt.remaining)
				answer(http.StatusForbidden, `{"message":"No access."}`)(w, r)
			})
			_, err := client.Issue(t.Context(), repository, 1)
			if !httpx.HasStatus(err, http.StatusForbidden) || !strings.HasPrefix(err.Error(), tt.want) || !strings.HasSuffix(err.Error(), "No access.") {
				t.Errorf("error = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestLabelsThatAreRightAlready(t *testing.T) {
	t.Parallel()
	ensure := func(ctx context.Context, c *Client) error {
		return c.EnsureLabel(ctx, repository, "bug", "ffffff", "Something is wrong")
	}
	remove := func(ctx context.Context, c *Client) error { return c.RemoveLabel(ctx, repository, 1, "bug") }
	tests := []struct {
		name   string
		call   func(context.Context, *Client) error
		status int
		fails  bool
	}{
		{"a new label", ensure, http.StatusCreated, false},
		{"a label that exists", ensure, http.StatusUnprocessableEntity, false},
		{"a new label without permission", ensure, http.StatusForbidden, true},
		{"take off a label", remove, http.StatusOK, false},
		{"take off a label that is gone", remove, http.StatusNotFound, false},
		{"take off a label without permission", remove, http.StatusForbidden, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			client := serve(t, "", answer(tt.status, `{}`))
			if err := tt.call(t.Context(), client); (err != nil) != tt.fails {
				t.Errorf("error = %v", err)
			}
		})
	}
}

// GraphQL answers with status 200 even when it refuses a change.
func TestCreateCommit(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, body, commit, problem string
	}{
		{"made", `{"data":{"createCommitOnBranch":{"commit":{"oid":"abc"}}}}`, "abc", ""},
		{"refused", `{"data":{"createCommitOnBranch":null},"errors":[{"message":"The branch has moved."},{"message":"Try again."}]}`, "", "create commit: The branch has moved."},
		{"no commit", `{"data":{"createCommitOnBranch":null}}`, "", "create commit: GitHub returned no commit"},
		{"no data", `{}`, "", "create commit: GitHub returned no commit"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			client := serve(t, "", answer(http.StatusOK, tt.body))
			commit, err := client.CreateCommit(t.Context(), Commit{Repository: repository, Branch: "topic", Message: "Change"})
			problem := ""
			if err != nil {
				problem = err.Error()
			}
			if commit != tt.commit || problem != tt.problem {
				t.Errorf("commit %q, error %q", commit, problem)
			}
		})
	}
}

// GitHub sends the log of a job from another host, which must not get the token.
func TestJobLogKeepsTheToken(t *testing.T) {
	t.Parallel()
	storage := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if sent := r.Header.Get("Authorization"); sent != "" {
			t.Errorf("the other host got %q", sent)
		}
		answer(http.StatusOK, "The log.\n")(w, r)
	}))
	t.Cleanup(storage.Close)
	client := serve(t, "secret", func(w http.ResponseWriter, r *http.Request) {
		if sent := r.Header.Get("Authorization"); sent != "Bearer secret" || r.URL.Path != "/repos/acme/web/actions/jobs/7/logs" {
			t.Errorf("GitHub got %q for %s", sent, r.URL)
		}
		http.Redirect(w, r, strings.Replace(storage.URL, "127.0.0.1", "localhost", 1), http.StatusFound)
	})
	log, err := client.JobLog(t.Context(), repository, 7)
	if err != nil || log != "The log.\n" {
		t.Errorf("log = %q, %v", log, err)
	}
}
