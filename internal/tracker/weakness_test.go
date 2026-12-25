package tracker

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/githubtest"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/publish"
	"github.com/yezz123/mendwire/internal/report"
	"github.com/yezz123/mendwire/internal/scanner"
	"github.com/yezz123/mendwire/internal/triage"
)

func files(found ...model.Weakness) bundle.Bundle {
	return bundle.Bundle{Repositories: []bundle.Repository{{
		Name: "acme/web", Commit: strings.Repeat("a", 40), Weaknesses: scanner.Weaknesses{Checked: []string{scanner.Zizmor}, Found: found},
	}}}
}

func unsafe(rule, file string, severity model.Severity) model.Weakness {
	return model.Weakness{Tool: scanner.Zizmor, Rule: rule, Title: "bad", File: file, Line: 3, Severity: severity, URL: "https://docs.zizmor.sh/" + rule}
}

func TestWeaknessIssueLifecycle(t *testing.T) {
	t.Parallel()
	tracker, server, at := newTracker(t)
	tracker.Config.Repositories = []config.Repository{{Name: "acme/web", Owner: "sam"}}
	low, high := unsafe("artipacked", "a.yml", model.SeverityLow), unsafe("unpinned-uses", "a.yml", model.SeverityHigh)
	if got := sync(t, tracker, files(low)); got != (Summary{}) || len(server.Issues) != 0 {
		t.Fatalf("only a low one: %+v", got)
	}
	if got := sync(t, tracker, files(high, low)); got.Created != 1 {
		t.Fatalf("a high one: %+v", got)
	}
	issue := server.Issues[0]
	if !slices.Equal(issue.Assignees, []string{"sam"}) {
		t.Errorf("assignees = %v", issue.Assignees)
	}
	issue.Assignees = []string{"someone"}                     // a person gave it to somebody else
	issue.Body = strings.ReplaceAll(issue.Body, "\n", "\r\n") // as after an edit in a browser
	requireText(t, issue.Body, "Due on 2026-12-31", "have 2 unsafe settings", "/blob/"+strings.Repeat("a", 40)+"/a.yml#L3", "- id: \"zizmor/unpinned-uses\"")

	later := files(high, low)
	later.Repositories[0].Commit = strings.Repeat("b", 40)
	if got := sync(t, tracker, later); got != (Summary{}) {
		t.Errorf("only the commit changed: %+v", got)
	}
	failed := files()
	failed.Repositories[0].Weaknesses = scanner.Weaknesses{Problems: []string{"zizmor could not run"}}
	if sync(t, tracker, failed); issue.State != "open" {
		t.Error("a tool that failed closed the issue")
	}

	at.now = at.now.AddDate(0, 0, 31)
	if _, text, err := tracker.Digest(context.Background()); err != nil || !strings.Contains(text, "| 2 | **1 day late** |") {
		t.Errorf("%v\n%s", err, text)
	}
	if got := sync(t, tracker, files(low)); got.Closed != 1 || issue.State != "closed" || !strings.Contains(issue.Body, "Found by zizmor") {
		t.Errorf("fixed: %+v, %s", got, issue.State)
	}
	if got := sync(t, tracker, files(low)); got != (Summary{}) {
		t.Errorf("still fixed: %+v", got)
	}
	low.Severity = model.SeverityHigh // nothing new, but it was not urgent before
	if got := sync(t, tracker, files(low)); got.Updated != 1 || issue.State != "open" || !strings.Contains(issue.Body, "Due on 2027-01-31") {
		t.Errorf("came back: %+v\n%s", got, issue.Body)
	}
	if got := sync(t, tracker, files(high)); got.Updated != 1 || issue.State != "open" {
		t.Errorf("another one instead: %+v", got)
	}

	issue.State = "closed" // by a person
	if got := sync(t, tracker, files(high)); got != (Summary{}) || issue.State != "closed" {
		t.Errorf("the issue was opened again: %+v", got)
	}
	if got := sync(t, tracker, files(high, unsafe("unpinned-uses", "b.yml", model.SeverityHigh))); got.Updated != 1 || issue.State != "open" {
		t.Errorf("something new: %+v", got)
	}
	if !slices.Equal(issue.Assignees, []string{"someone"}) {
		t.Errorf("assignees at the end = %v", issue.Assignees)
	}
}

func TestTheIssueLinksToTheRepair(t *testing.T) {
	t.Parallel()
	tracker, server, _ := newTracker(t)
	found := files(unsafe("unpinned-uses", "a.yml", model.SeverityHigh))
	const link = "[A pull request](https://github.test/pull/1) repairs some of them"
	for _, step := range []struct {
		name      string
		published []publish.Result
		linked    bool
	}{
		{"before the first one", nil, false},
		{"open", []publish.Result{{Repository: "acme/web", URL: "https://github.test/pull/2"}, {Repository: "acme/api", Workflows: true, URL: "https://github.test/pull/3"}, {Repository: "acme/web", Workflows: true, URL: "https://github.test/pull/1"}}, true},
		{"closed", []publish.Result{{Repository: "acme/web", Workflows: true, URL: "https://github.test/pull/1", Closed: true}}, false},
	} {
		sync(t, tracker, found, step.published...)
		if body := server.Issues[0].Body; strings.Contains(body, link) != step.linked || strings.Contains(body, "pull/2") || strings.Contains(body, "pull/3") {
			t.Errorf("%s:\n%s", step.name, body)
		}
	}
}

// Closing the issue is a decision about the secrets that were there by then, not
// about the file.
func TestANewSecretOpensAClosedIssue(t *testing.T) {
	t.Parallel()
	secrets := func(lines []int) bundle.Bundle {
		run := files()
		run.Repositories[0].Weaknesses.Checked = []string{scanner.Gitleaks}
		for _, line := range lines {
			run.Repositories[0].Weaknesses.Found = append(run.Repositories[0].Weaknesses.Found,
				model.Weakness{Tool: scanner.Gitleaks, Rule: "private-key", File: "config.py", Line: line, Severity: model.SeverityCritical})
		}
		return run
	}
	for name, tt := range map[string]struct {
		first, left, later []int // the lines with secrets
	}{
		"after the first one is gone": {[]int{3}, nil, []int{40}},
		"next to the first one":       {[]int{3}, []int{3}, []int{3, 40}},
		"after one of two is gone":    {[]int{3, 5}, []int{3}, []int{3, 40}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tracker, server, at := newTracker(t)
			sync(t, tracker, secrets(tt.first))
			issue := server.Issues[0]
			issue.State = "closed" // by a person
			for range 2 {
				at.now = at.now.AddDate(0, 0, 1)
				if got := sync(t, tracker, secrets(tt.left)); got.Closed != 0 || issue.State != "closed" {
					t.Errorf("nothing new: %+v, issue %s", got, issue.State)
				}
			}
			if got := sync(t, tracker, secrets(tt.later)); got != (Summary{Updated: 1}) || issue.State != "open" {
				t.Errorf("a new secret: %+v, issue %s", got, issue.State)
			}
			requireText(t, issue.Body, "/config.py#L40", "Due on 2026-12-10", fmt.Sprintf("have %s that can be", report.Count(len(tt.later), "text")))
		})
	}
}

func TestEachToolHasItsOwnIssue(t *testing.T) {
	t.Parallel()
	tracker, server, at := newTracker(t)
	setting := unsafe("unpinned-uses", "a.yml", model.SeverityHigh)
	sync(t, tracker, files(setting))
	at.now = at.now.AddDate(0, 0, 31)
	both := files(setting, model.Weakness{Tool: scanner.Gitleaks, Rule: "private-key", File: "key.pem", Line: 1, Severity: model.SeverityCritical})
	both.Repositories[0].Weaknesses.Found = append(both.Repositories[0].Weaknesses.Found,
		model.Weakness{Tool: scanner.Trivy, Rule: "AWS-0092", Title: "public", File: "cloud/main.tf", Line: 7, Severity: model.SeverityHigh, URL: "https://avd.aquasec.com/misconfig/aws-0092"})
	both.Repositories[0].Weaknesses.Checked = []string{scanner.Gitleaks, scanner.Zizmor, scanner.Trivy}
	if got := sync(t, tracker, both); got != (Summary{Created: 2}) || len(server.Issues) != 3 {
		t.Errorf("summary = %+v with %d issues", got, len(server.Issues))
	}
	_, text, err := tracker.Digest(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	requireText(t, text, "| [Unsafe workflows in acme/web (high)](https://github.test/issues/1) | 1 | **1 day late** |\n"+
		"| [Leaked secrets in acme/web (critical)](https://github.test/issues/2) | 1 | 2027-01-08 |\n"+
		"| [Unsafe server settings in acme/web (high)](https://github.test/issues/3) | 1 | 2027-01-31 |\n")
	requireText(t, server.Issues[1].Body, "The files of acme/web have 1 text that can be a password, a key or a token. This issue never shows a value.")
	requireText(t, server.Issues[2].Body, "The files of acme/web that describe servers, containers or clouds have 1 unsafe setting. They can let strangers read data",
		"[trivy/AWS-0092](https://avd.aquasec.com/misconfig/aws-0092): public", "- id: \"trivy/AWS-0092\"", "Found by Trivy.")
}

// GitHub refuses a text that is too long. So an issue about many problems does
// not name them all, but it still has to notice a new one.
func TestAnIssueAboutCodeShowsWhatTheAgentSays(t *testing.T) {
	t.Parallel()
	run := files(model.Weakness{Tool: scanner.Opengrep, Rule: "python-sql-injection", File: "shop.py", Line: 5, Severity: model.SeverityHigh})
	run.Repositories[0].Weaknesses.Checked = []string{scanner.Opengrep}
	run.Repositories[0].Judged = triage.Judged{Judgements: []triage.Judgement{
		{Rule: "opengrep/python-sql-injection", File: "shop.py", Line: 5, Verdict: triage.Harmless, Reason: "Only three names are allowed."},
	}}
	for mode, shown := range map[config.TriageMode]bool{config.TriageOff: false, config.TriageWatch: false, config.TriageSuggest: true, config.TriageLead: true} {
		tracker, server, _ := newTracker(t)
		tracker.Config.Triage.Mode = mode
		sync(t, tracker, run)
		body := server.Issues[0].Body
		requireText(t, body, "**Priority: high.** Due on", "The code of acme/web has 1 place that can be a mistake.") // whatever the agent says
		if strings.Contains(body, "| harmless, not confirmed | [shop.py:5](") != shown || strings.Contains(body, "Only three names are allowed.") != shown {
			t.Errorf("%s:\n%s", mode, body)
		}
		if got := sync(t, tracker, run); got != (Summary{}) {
			t.Errorf("%s: the same answer changed the issue: %+v", mode, got)
		}
	}
}

func TestManyProblemsFitIntoOneIssue(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("a folder @ (1)/", 14)
	for name, tt := range map[string]struct {
		rules, files, lines int
		folder              string
		left                string // of the table
	}{
		"in many files":        {1, 400, 1, ".github/workflows/", ""},
		"in one file":          {1, 1, 3000, ".github/workflows/", ""},
		"with long names":      {1, 400, 2, long, ""},
		"of many kinds":        {150, 12, 1, "src/testdata/", "\nand 1575 more.\n"},
		"with very long names": {30, 10, 1, long + long + long + long, "\nand 291 more.\n"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var found []model.Weakness
			for rule := range tt.rules {
				for file := range tt.files {
					for line := range tt.lines {
						one := unsafe(fmt.Sprintf("rule-%03d", rule), fmt.Sprintf("%s%04d.yml", tt.folder, file), model.SeverityHigh)
						one.Title, one.Line = strings.Repeat("an action is not pinned to a hash ", 4), line+1
						found = append(found, one)
					}
				}
			}
			tracker, server, _ := newTracker(t)
			if got := sync(t, tracker, files(found...)); got != (Summary{Created: 1}) {
				t.Fatalf("summary = %+v", got)
			}
			issue := server.Issues[0]
			requireText(t, issue.Body, fmt.Sprintf("have %d unsafe settings", len(found)), tt.left)
			if len(issue.Body) > maxIssue {
				t.Errorf("the issue has %d bytes", len(issue.Body))
			}
			_, digest, err := tracker.Digest(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			requireText(t, digest, fmt.Sprintf("| %d | 2026-12-31 |\n", len(found)))

			later := files(found...)
			later.Repositories[0].Commit = strings.Repeat("b", 40)
			if got := sync(t, tracker, later); got != (Summary{}) {
				t.Errorf("only the commit changed: %+v", got)
			}
			issue.State = "closed" // by a person
			for gone := range 3 {
				if got := sync(t, tracker, files(found[gone:]...)); issue.State != "closed" || gone == 0 && got != (Summary{}) {
					t.Errorf("nothing new, and %d are gone: %+v, issue %s", gone, got, issue.State)
				}
			}
			if got := sync(t, tracker, files(append(found, unsafe("rule-999", "new.yml", model.SeverityHigh))...)); got != (Summary{Updated: 1}) || issue.State != "open" {
				t.Errorf("something new: %+v, issue %s", got, issue.State)
			}
		})
	}
}

// The first versions stored every problem with its title and its line.
func TestAnOldRecordOfFilesStillCounts(t *testing.T) {
	t.Parallel()
	for _, state := range []string{"open", "closed"} {
		t.Run(state, func(t *testing.T) {
			t.Parallel()
			known := unsafe("unpinned-uses", "a.yml", model.SeverityHigh)
			tracker, server, at := newTracker(t)
			issue := &githubtest.Issue{Number: 1, Title: "Old", Body: "Old text.\n\n" + oldRecordOfFiles + "\n", State: state, Names: []string{weaknessLabel}}
			server.Issues = []*githubtest.Issue{issue}
			at.now = at.now.AddDate(0, 0, 2)
			if _, digest, err := tracker.Digest(t.Context()); err != nil || strings.Contains(digest, "| 1 | 2026-12-31 |\n") != (state == "open") {
				t.Errorf("%v\n%s", err, digest)
			}

			known.Line = 40 // somebody has edited the file
			sync(t, tracker, files(known))
			if issue.State != state || len(server.Issues) != 1 {
				t.Errorf("the issue is %s, and there are %d", issue.State, len(server.Issues))
			}
			if state == "open" {
				requireText(t, issue.Body, "Due on 2026-12-31", "/a.yml#L40")
			}
			if sync(t, tracker, files(known, unsafe("unpinned-uses", "b.yml", model.SeverityHigh))); issue.State != "open" {
				t.Error("something new did not open the issue")
			}
		})
	}
}

// All new issues share one limit, and the most urgent ones come first.
func TestNewIssuesAboutFilesAreLimitedToo(t *testing.T) {
	t.Parallel()
	tracker, server, at := newTracker(t)
	tracker.Config.Tracker.NewIssues = 1
	var run bundle.Bundle
	for _, name := range []string{"acme/api", "acme/web", "acme/docs"} {
		repository := files(unsafe("unpinned-uses", "a.yml", model.SeverityHigh)).Repositories[0]
		repository.Name = name
		run.Repositories = append(run.Repositories, repository)
	}
	run.Repositories[1].Weaknesses.Found[0].Severity = model.SeverityCritical
	for i, want := range []string{"Unsafe workflows in acme/web (critical)", "Unsafe workflows in acme/api (high)", "Unsafe workflows in acme/docs (high)"} {
		if got := sync(t, tracker, run); got != (Summary{Created: 1, Waiting: 2 - i}) || server.Issues[i].Title != want {
			t.Errorf("run %d: %+v, issue %q", i+1, got, server.Issues[i].Title)
		}
		at.now = at.now.AddDate(0, 0, 1)
	}

	run.Repositories = run.Repositories[:1]
	run.Repositories[0].Scan.Findings = []model.Finding{finding("CVE-2026-1", model.SeverityHigh), finding("CVE-2026-2", model.SeverityCritical)}
	run.Repositories[0].Weaknesses.Checked = []string{scanner.Gitleaks}
	run.Repositories[0].Weaknesses.Found = []model.Weakness{{Tool: scanner.Gitleaks, Rule: "private-key", File: "key.pem", Severity: model.SeverityCritical}}
	for i, want := range []string{"CVE-2026-2 in @acme/ui (critical)", "Leaked secrets in acme/api (critical)", "CVE-2026-1 in @acme/ui (high)"} {
		if got := sync(t, tracker, run); got != (Summary{Created: 1, Waiting: 2 - i}) || server.Issues[3+i].Title != want {
			t.Errorf("a secret between two vulnerabilities, run %d: %+v, issue %q", i+1, got, server.Issues[3+i].Title)
		}
	}
}
