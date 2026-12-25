package tracker

import (
	"fmt"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/publish"
	"github.com/yezz123/mendwire/internal/scanner"
)

func mistakes(names ...string) bundle.Bundle {
	var found []model.Weakness
	for _, name := range names {
		found = append(found, model.Weakness{Tool: scanner.Opengrep, Rule: "python-sql-injection", File: name, Line: 5, Severity: model.SeverityHigh})
	}
	run := files(found...)
	run.Repositories[0].Weaknesses.Checked = []string{scanner.Opengrep}
	return run
}

func corrected(name string, change func(*publish.Result)) publish.Result {
	made := publish.Result{Repository: "acme/web", Package: "code/python-sql-injection", Code: &bundle.CodeRepair{Rule: "python-sql-injection", File: name}}
	change(&made)
	return made
}

func TestAnIssueAboutCodeLinksTheRepairs(t *testing.T) {
	t.Parallel()
	const link = "- [Draft pull request](https://github.test/pull/7) for `python-sql-injection` in `shop.py`\n"
	tracker, server, _ := newTracker(t)
	run := mistakes("shop.py", "pay.py")
	open := corrected("shop.py", func(r *publish.Result) { r.URL = "https://github.test/pull/7" })
	sync(t, tracker, run, open)
	requireText(t, server.Issues[0].Body, "### Repairs", link, "Read every line before you use one.")
	if got := sync(t, tracker, run, open); got != (Summary{}) {
		t.Errorf("the same pull request changed the issue: %+v", got)
	}
	sync(t, tracker, run, corrected("shop.py", func(r *publish.Result) { r.URL, r.Closed = "https://github.test/pull/7", true }))
	if body := server.Issues[0].Body; strings.Contains(body, "Repairs") {
		t.Errorf("it links a closed pull request:\n%s", body)
	}
}

func TestAnIssueKeepsTheRepairForAPublicRepository(t *testing.T) {
	t.Parallel()
	tracker, server, _ := newTracker(t)
	run := mistakes("shop.py", "pay.py")
	sync(t, tracker, run, corrected("shop.py", func(r *publish.Result) { r.Change = "+db.execute(sql, [shoe])\n" }))
	want := []string{"acme/web is public, so these have no pull request", "```diff\n+db.execute(sql, [shoe])\n```", "<summary>A repair for python-sql-injection in shop.py</summary>"}
	requireText(t, server.Issues[0].Body, want...)

	// The agent does not write the same one again, so the next runs say nothing.
	if got := sync(t, tracker, run); got != (Summary{}) {
		t.Errorf("the next run changed the issue: %+v", got)
	}
	requireText(t, server.Issues[0].Body, want...)

	sync(t, tracker, mistakes("pay.py")) // somebody used it
	if body := server.Issues[0].Body; strings.Contains(body, "shoe") {
		t.Errorf("it shows a repair of what is gone:\n%s", body)
	}
}

func TestLongRepairsFitIntoAnIssue(t *testing.T) {
	t.Parallel()
	for name, line := range map[string]string{"plain": "+ a line of code\n", "as JSON": "+<<<<<<>>>>>>&&&&&&\n"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tracker, server, _ := newTracker(t)
			var names []string
			var published []publish.Result
			for i := range 600 {
				names = append(names, fmt.Sprintf("%s%04d.py", strings.Repeat("folder/", 10), i))
				if i < 30 {
					published = append(published, corrected(names[i], func(r *publish.Result) { r.Change = strings.Repeat(line, 9000/len(line)) }))
				}
			}
			if got := sync(t, tracker, mistakes(names...), published...); got != (Summary{Created: 1}) {
				t.Fatalf("summary = %+v", got)
			}
			if body := server.Issues[0].Body; len(body) > maxIssue || !strings.Contains(body, "The code of acme/web has 600 places") {
				t.Errorf("the issue has %d bytes", len(body))
			}
		})
	}
}
