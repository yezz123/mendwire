package tracker

import (
	"strings"
	"testing"
)

func TestPostEvalReusesTheIssue(t *testing.T) {
	t.Parallel()
	tracker, server, _ := newTracker(t)
	first, err := tracker.PostEval(t.Context(), "first result")
	if err != nil {
		t.Fatal(err)
	}
	second, err := tracker.PostEval(t.Context(), "second result")
	if err != nil {
		t.Fatal(err)
	}
	if len(server.Issues) != 1 {
		t.Fatalf("%d issues, want 1", len(server.Issues))
	}
	issue := server.Issues[0]
	if issue.Title != "Mendwire eval" || len(issue.Names) != 1 || issue.Names[0] != "mendwire-eval" {
		t.Errorf("the issue is %q with the labels %v", issue.Title, issue.Names)
	}
	if len(issue.Comments) != 2 || issue.Comments[0].Body != "first result" || issue.Comments[1].Body != "second result" {
		t.Errorf("the comments are %+v", issue.Comments)
	}
	if first == "" || first != second {
		t.Errorf("the addresses are %q and %q, and they should be one", first, second)
	}
}

func TestPostEvalTakesTheOldestOpenIssueWithTheTitle(t *testing.T) {
	t.Parallel()
	tracker, server, _ := newTracker(t)
	ctx := t.Context()
	name := tracker.Config.Tracker.Repository
	other, err := tracker.GitHub.CreateIssue(ctx, name, "Mendwire eval, old", "x", []string{"mendwire-eval"})
	if err != nil {
		t.Fatal(err)
	}
	closed, err := tracker.GitHub.CreateIssue(ctx, name, "Mendwire eval", "x", []string{"mendwire-eval"})
	if err != nil {
		t.Fatal(err)
	}
	oldest, err := tracker.GitHub.CreateIssue(ctx, name, "Mendwire eval", "x", []string{"mendwire-eval"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tracker.GitHub.CreateIssue(ctx, name, "Mendwire eval", "x", []string{"mendwire-eval"}); err != nil {
		t.Fatal(err)
	}
	unlabelled, err := tracker.GitHub.CreateIssue(ctx, name, "Mendwire eval", "x", []string{"other"})
	if err != nil {
		t.Fatal(err)
	}
	server.Issues[closed.Number-1].State = "closed"
	if _, err := tracker.PostEval(ctx, "result"); err != nil {
		t.Fatal(err)
	}
	for _, issue := range server.Issues {
		want := 0
		if issue.Number == oldest.Number {
			want = 1
		}
		if len(issue.Comments) != want {
			t.Errorf("issue %d (%q, %s) has %d comments, want %d", issue.Number, issue.Title, issue.State, len(issue.Comments), want)
		}
	}
	if len(server.Issues) != 5 || other.Number == 0 || unlabelled.Number == 0 {
		t.Errorf("%d issues, and PostEval should create none", len(server.Issues))
	}
}

func TestPostEvalCutsATextThatIsTooLong(t *testing.T) {
	t.Parallel()
	tracker, server, _ := newTracker(t)
	text := strings.Repeat("a row of the table\n", 5000)
	if _, err := tracker.PostEval(t.Context(), text); err != nil {
		t.Fatal(err)
	}
	body := server.Issues[0].Comments[0].Body
	if len(body) >= 65_536 || !strings.HasPrefix(body, "a row of the table\n") || !strings.Contains(body, "left out") {
		t.Errorf("the comment has %d bytes and ends %q", len(body), body[max(0, len(body)-80):])
	}
}

func TestPostEvalOnCommentsOnAPullRequestAndMakesNothingElse(t *testing.T) {
	t.Parallel()
	tracker, server, _ := newTracker(t)
	if err := tracker.PostEvalOn(t.Context(), 7, "result"); err != nil {
		t.Fatal(err)
	}
	if got := server.PullComments[7]; len(got) != 1 || got[0].Body != "result" {
		t.Errorf("the comments on the pull request are %+v", got)
	}
	if len(server.Issues) != 0 || server.Writes != 1 {
		t.Errorf("%d issues and %d writes, want none and one: no issue and no label", len(server.Issues), server.Writes)
	}
}

func TestPostEvalRefusesAPublicTracker(t *testing.T) {
	t.Parallel()
	tracker, server, _ := newTracker(t)
	server.Private = false
	_, err := tracker.PostEval(t.Context(), "result")
	if err == nil || !strings.Contains(err.Error(), "allow_public") {
		t.Fatalf("the error is %v, and it should name tracker.allow_public", err)
	}
	if server.Writes != 0 || len(server.Issues) != 0 {
		t.Errorf("%d writes and %d issues: a public tracker gets no label, no issue and no comment", server.Writes, len(server.Issues))
	}
}

func TestPostEvalOnRefusesAPublicTracker(t *testing.T) {
	t.Parallel()
	tracker, server, _ := newTracker(t)
	server.Private = false
	err := tracker.PostEvalOn(t.Context(), 7, "result")
	if err == nil || !strings.Contains(err.Error(), "allow_public") {
		t.Fatalf("the error is %v, and it should name tracker.allow_public", err)
	}
	if server.Writes != 0 || len(server.PullComments[7]) != 0 {
		t.Errorf("%d writes and %d comments", server.Writes, len(server.PullComments[7]))
	}
}

func TestAPublicTrackerWithAllowPublicGetsTheEval(t *testing.T) {
	t.Parallel()
	tracker, server, _ := newTracker(t)
	server.Private = false
	tracker.Config.Tracker.AllowPublic = true
	if _, err := tracker.PostEval(t.Context(), "result"); err != nil {
		t.Fatal(err)
	}
	if err := tracker.PostEvalOn(t.Context(), 7, "result"); err != nil {
		t.Fatal(err)
	}
	if len(server.Issues[0].Comments) != 1 || len(server.PullComments[7]) != 1 {
		t.Error("the comments were not posted")
	}
}
