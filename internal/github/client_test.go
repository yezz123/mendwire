package github

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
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

// GitHub names the next page in a header. The place in it counts, because GitHub
// refuses page numbers after the first 1,000 issues.
func TestListsReadEveryPage(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		total    int
		requests int32
	}{
		{"nothing", 0, 1},
		{"less than a page", 99, 1},
		{"a full page", 100, 1},
		{"three pages", 201, 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var requests atomic.Int32
			client := serve(t, "", func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				start, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Query().Get("after"), "a+b="))
				comments := []Comment{}
				for id := start + 1; id <= min(start+100, tt.total); id++ {
					comments = append(comments, Comment{ID: int64(id)})
				}
				if start+100 < tt.total { // another host must not get the token
					w.Header().Set("Link", fmt.Sprintf(`<https://github.test/repositories/1?page=1>; rel="prev", `+
						`<https://github.test/repositories/1?per_page=100&after=a%%2Bb%%3D%d>; rel="next", <https://github.test/repositories/1?page=9>; rel="last"`, start+100))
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
	comments := func(ctx context.Context, c *Client) (int, error) {
		found, err := c.Comments(ctx, repository, 1)
		return len(found), err
	}
	issues := func(ctx context.Context, c *Client) (int, error) {
		found, err := c.Issues(ctx, repository, "bug")
		return len(found), err
	}
	tests := []struct {
		name     string
		call     func(context.Context, *Client) (int, error)
		endless  string // a part of the address
		entries  int
		requests int32
		problem  string
	}{
		{"comments", comments, "comments", 0, 100, "/repos/acme/web/issues/1/comments has more than 100 pages"},
		{"open issues", issues, "state=open", 0, 100, `acme/web has more than 10000 open issues with the label "bug"; close those that nobody will work on, or give some projects another tracker`},
		{"closed issues", issues, "state=closed", 21, 21, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var requests atomic.Int32
			client := serve(t, "", func(w http.ResponseWriter, r *http.Request) {
				number := requests.Add(1)
				if strings.Contains(r.URL.String(), tt.endless) {
					w.Header().Set("Link", "<https://github.test/issues?"+r.URL.RawQuery+`>; rel="next"`)
				}
				answer(http.StatusOK, fmt.Sprintf(`[{"number":%d}]`, number))(w, r)
			})
			entries, err := tt.call(t.Context(), client)
			problem := ""
			if err != nil {
				problem = err.Error()
			}
			if entries != tt.entries || requests.Load() != tt.requests || problem != tt.problem {
				t.Errorf("%d entries after %d requests, error = %v", entries, requests.Load(), err)
			}
		})
	}
}

// A link that nobody can read must not look like the end of the list: Mendwire
// would open issues again that it does not see.
func TestListsNeedAReadableLink(t *testing.T) {
	t.Parallel()
	client := serve(t, "", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Link", `<https://github.test/%zz>; rel="next"`)
		answer(http.StatusOK, "[{}]")(w, r)
	})
	if _, err := client.Comments(t.Context(), repository, 1); err == nil || !strings.Contains(err.Error(), "read the link to the next page") {
		t.Errorf("error = %v", err)
	}
}

func FuzzNextPage(f *testing.F) {
	f.Add(`<https://github.test/issues?page=1>; rel="prev", <https://github.test/issues?after=a%3D%3D&page=3>; rel="next"`, "a, <b>")
	f.Add(`<%zz>; rel="next"`, "")
	f.Fuzz(func(t *testing.T, link, value string) {
		_, _ = nextPage(http.Header{"Link": {link}}) // must not panic
		want := url.Values{"after": {value}, "per_page": {"100"}}
		got, err := nextPage(http.Header{"Link": {"<https://github.test/issues?" + want.Encode() + `>; rel="next"`}})
		if err != nil || !maps.EqualFunc(got, want, slices.Equal) {
			t.Errorf("read %q, %v, want %q", got, err, want)
		}
	})
}

// GitHub lists only what is open unless a request asks for more. Without the
// closed ones, Mendwire would do again what a person has declined.
func TestListsAskForClosedOnesToo(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		call func(context.Context, *Client) error
		want []string
	}{
		{"issues", func(ctx context.Context, c *Client) error {
			_, err := c.Issues(ctx, repository, "bug")
			return err
		}, []string{"/repos/acme/web/issues?labels=bug&per_page=100&state=open", "/repos/acme/web/issues?direction=desc&labels=bug&per_page=100&sort=updated&state=closed"}},
		{"pull requests", func(ctx context.Context, c *Client) error {
			_, err := c.PullRequests(ctx, repository, "mendwire/npm/ui")
			return err
		}, []string{"/repos/acme/web/pulls?direction=desc&head=acme%3Amendwire%2Fnpm%2Fui&per_page=100&sort=created&state=all"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var requests atomic.Int32
			client := serve(t, "", func(w http.ResponseWriter, r *http.Request) {
				if number := int(requests.Add(1)); number > len(tt.want) || r.URL.String() != tt.want[number-1] {
					t.Errorf("request %d asked for %s", number, r.URL)
				}
				answer(http.StatusOK, "[]")(w, r)
			})
			if err := tt.call(t.Context(), client); err != nil || int(requests.Load()) != len(tt.want) {
				t.Errorf("%d requests, error = %v", requests.Load(), err)
			}
		})
	}
}

func TestIssuesAreTheNewestFirst(t *testing.T) {
	t.Parallel()
	client := serve(t, "", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("state") == "closed" { // somebody closes number 3 after the first answer
			answer(http.StatusOK, `[{"number":1,"state":"closed"},{"number":3,"state":"closed"},{"number":4,"state":"closed","pull_request":{}}]`)(w, r)
			return
		}
		answer(http.StatusOK, `[{"number":5,"state":"open","pull_request":{"url":"https://github.test/pull/5"}},{"number":3,"state":"open"},{"number":2,"state":"open","pull_request":null}]`)(w, r)
	})
	issues, err := client.Issues(t.Context(), repository, "bug")
	var got []string
	for _, issue := range issues {
		got = append(got, fmt.Sprintf("%d %s", issue.Number, issue.State))
	}
	if want := []string{"3 closed", "2 open", "1 closed"}; err != nil || !slices.Equal(got, want) {
		t.Errorf("issues = %q, %v, want %q", got, err, want)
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
			client := serve(t, "", func(w http.ResponseWriter, r *http.Request) {
				// Without the parent, a push of a person would be lost under the commit.
				if text, _ := io.ReadAll(r.Body); !strings.Contains(string(text), `"expectedHeadOid":"parent"`) {
					t.Errorf("asked for %s", text)
				}
				answer(http.StatusOK, tt.body)(w, r)
			})
			commit, err := client.CreateCommit(t.Context(), Commit{Repository: repository, Branch: "topic", Parent: "parent", Message: "Change"})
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

func TestCaseMakesNoDifferenceInLabels(t *testing.T) {
	t.Parallel()
	issue := Issue{Labels: []Label{{Name: "bug"}, {Name: "Mendwire"}}} // a person made the label first
	if !issue.Has("mendwire") || issue.Has("triage") {
		t.Errorf("labels = %v", issue.Labels)
	}
}
