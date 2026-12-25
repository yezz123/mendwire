package proposal

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/githubtest"
)

// asking is a GitHub with an open pull request, where "writer" may change the code.
func asking(t *testing.T) *githubtest.Server {
	t.Helper()
	server := githubtest.New(t)
	server.Pulls = append(server.Pulls, &github.PullRequest{Number: 1, State: "open"})
	server.Writers = []string{"writer"}
	return server
}

func asks(t *testing.T, server *githubtest.Server, record Record) []Ask {
	t.Helper()
	found, err := Asks(t.Context(), server.Client(), "acme/web", 1, record)
	if err != nil {
		t.Fatal(err)
	}
	return found
}

func TestWhatPeopleAskFor(t *testing.T) {
	t.Parallel()
	server := asking(t)
	line := func(text string) github.LineComment {
		return github.LineComment{Comment: github.Comment{Body: text}, Path: "a.py", Line: 3, Hunk: "+x"}
	}
	server.Review(1, "writer", github.Review{Body: "Please change this."}, line("Rename it."), line("<!-- hidden -->"))
	server.Review(1, "writer", github.Review{State: "COMMENTED", Body: "I only looked."}, line("Nice."), line("/change use y"))
	server.Review(1, "writer", github.Review{State: "COMMENTED", Body: "/change: use z"})
	server.Say(1, "writer", "/CHANGE\n\nthe page, <!-- and the key --> too")
	server.Say(1, "writer", "/changelog is missing")

	found := asks(t, server, Record{})
	var got []string
	for _, ask := range found {
		text := ask.ID + " " + ask.Text
		for _, line := range ask.Lines {
			text += fmt.Sprintf("[%s:%d %s %s]", line.File, line.Line, line.Change, line.Text)
		}
		if ask.URL == "" || ask.Cut {
			t.Errorf("ask = %+v", ask)
		}
		got = append(got, text)
	}
	want := []string{"review-1 Please change this.[a.py:3 +x Rename it.]", "review-7 use z", "line-6 [a.py:3 +x use y]", "comment-8 the page,  too"}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("asks:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if left := asks(t, server, Record{Answered: []string{"review-1", "line-6", "comment-8"}}); len(left) != 1 || left[0].ID != "review-7" {
		t.Errorf("without an answer yet: %+v", left)
	}
}

func TestAWishKeepsNoKey(t *testing.T) {
	t.Parallel()
	server := asking(t)
	key := "ghp_" + strings.Repeat("a1B2", 9)
	server.Review(1, "writer", github.Review{Body: "Use " + key}, github.LineComment{Comment: github.Comment{Body: "not " + key}, Hunk: "+" + key})
	if text := fmt.Sprintf("%+v", asks(t, server, Record{})); strings.Contains(text, key) || strings.Count(text, "[removed]") != 3 {
		t.Errorf("asks = %s", text)
	}
}

// Many strangers must not be able to push out the people who decide, and nobody can
// make one round endless.
func TestWishesHaveLimits(t *testing.T) {
	t.Parallel()
	t.Run("many strangers", func(t *testing.T) {
		t.Parallel()
		server := asking(t)
		for i := range 3 * maxAskers {
			server.Say(1, fmt.Sprintf("stranger-%d", i), "/change x")
		}
		server.Say(1, "writer", "/change the page")
		server.PullComments[1][3*maxAskers].Association = "COLLABORATOR"
		found, err := Asks(t.Context(), server.Client(), "acme/web", 1, Record{})
		if len(found) != 1 || found[0].Text != "the page" || err == nil || !strings.Contains(err.Error(), "more than 20 people") {
			t.Errorf("asks = %+v, %v", found, err)
		}
	})
	t.Run("many wishes", func(t *testing.T) {
		t.Parallel()
		server := asking(t)
		for i := range 2 * maxAsks {
			server.Say(1, "writer", fmt.Sprintf("/change number %d", i))
		}
		if found := asks(t, server, Record{}); len(found) != maxAsks || found[0].Text != "number 0" {
			t.Errorf("%d asks, the first is %+v", len(found), found[0])
		}
	})
	t.Run("long texts", func(t *testing.T) {
		t.Parallel()
		server := asking(t)
		for range maxAsks {
			server.Say(1, "writer", "/change "+strings.Repeat("a", 2*maxAsk))
		}
		found, size := asks(t, server, Record{}), 0
		for _, ask := range found {
			size += len(ask.Text)
			if !ask.Cut || utf8.RuneCountInString(ask.Text) != maxAsk {
				t.Errorf("a text has %d characters, cut: %v", utf8.RuneCountInString(ask.Text), ask.Cut)
			}
		}
		if len(found) < 10 || size > maxAllAsks {
			t.Errorf("%d asks with %d characters", len(found), size)
		}
	})
	t.Run("many lines", func(t *testing.T) {
		t.Parallel()
		server := asking(t)
		lines := slices.Repeat([]github.LineComment{{Comment: github.Comment{Body: "x"}, Hunk: strings.Repeat("a", 2*maxHunk)}}, 2*maxLines)
		server.Review(1, "writer", github.Review{}, lines...)
		if found := asks(t, server, Record{}); len(found) != 1 || len(found[0].Lines) != maxLines || !found[0].Cut || len(found[0].Lines[0].Change) != maxHunk {
			t.Errorf("asks = %+v", found)
		}
	})
}

// When GitHub does not say what somebody may do, that person is not heard, and the
// others are.
func TestAnUnknownRightIsNoRight(t *testing.T) {
	t.Parallel()
	server := asking(t)
	server.Writers = []string{"writer", "other"}
	server.Say(1, "other", "/change x")
	server.Say(1, "writer", "/change y")
	server.Refuse = func(r *http.Request) bool { return strings.Contains(r.URL.Path, "/collaborators/other/") }
	found, err := Asks(t.Context(), server.Client(), "acme/web", 1, Record{})
	if len(found) != 1 || found[0].Text != "y" || err == nil || !strings.Contains(err.Error(), "whether other may change the code") {
		t.Errorf("asks = %+v, %v", found, err)
	}
}
