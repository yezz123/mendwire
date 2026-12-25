package tracker

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/githubtest"
	"github.com/yezz123/mendwire/internal/llm"
	"github.com/yezz123/mendwire/internal/marker"
	"github.com/yezz123/mendwire/internal/spend"
	"github.com/yezz123/mendwire/skills"
)

func TestCosts(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tracker, server, at := newTracker(t)
	add := func(usd float64) {
		t.Helper()
		if err := tracker.Settle(ctx, "", spend.Report{At: at.now, USD: usd}); err != nil {
			t.Fatal(err)
		}
	}
	if add(0); len(server.Issues) != 0 {
		t.Error("a run without a cost made an issue")
	}
	add(1.25)
	add(1.25) // a job that ran again
	at.now = at.now.AddDate(0, 0, 25)
	add(0.50)
	_, text, err := tracker.Digest(ctx)
	if err != nil || !strings.Contains(text, "| Cost of the agent, last 30 days | $1.75 |") {
		t.Errorf("%v\n%s", err, text)
	}
	at.now = at.now.AddDate(0, 0, 40)
	add(0.10)
	var state costRecord
	if len(server.Issues) != 1 || server.Issues[0].State != "closed" || !marker.Read(server.Issues[0].Body, &state) || len(state.Runs) != 2 {
		t.Errorf("issues = %d, runs = %+v", len(server.Issues), state.Runs)
	}
	requireText(t, server.Issues[0].Body, "Last 30 days: **$0.10**")
}

// The issue is made first and closed then, and its text says that it is closed.
func TestTheIssueAboutCostsIsClosedLater(t *testing.T) {
	t.Parallel()
	tracker, server, at := newTracker(t)
	server.Refuse = func(r *http.Request) bool { return r.Method == http.MethodPatch }
	if err := tracker.Settle(t.Context(), "", spend.Report{At: at.now, USD: 1}); err == nil {
		t.Error("nothing was refused")
	}
	server.Refuse = nil
	at.now = at.day(1)
	if err := tracker.Settle(t.Context(), "", spend.Report{At: at.now, USD: 1}); err != nil {
		t.Fatal(err)
	}
	if len(server.Issues) != 1 || server.Issues[0].State != "closed" {
		t.Errorf("%d issues, and the first is %s", len(server.Issues), server.Issues[0].State)
	}
}

// Every request in an issue is a run, too.
func TestCostsOfManyRunsFit(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	tracker, server, at := newTracker(t)
	var state costRecord
	for i := range 2 * maxRuns {
		state.Runs = append(state.Runs, costOfRun{At: at.now.Add(-time.Duration(i+1) * 15 * time.Minute), USD: 123.25})
	}
	text, err := marker.Append("", state)
	if err != nil {
		t.Fatal(err)
	}
	server.Issues = []*githubtest.Issue{{Number: 1, Title: costTitle, Body: text, State: "closed", Names: []string{costLabel}}}
	if err := tracker.Settle(ctx, "", spend.Report{At: at.now, USD: 123.25}); err != nil {
		t.Fatal(err)
	}
	kept, _, err := tracker.costs(ctx)
	if want := 123.25 * (2*maxRuns + 1); err != nil || len(kept.Runs) != maxRuns || kept.since(at.now.Add(-month)) != want {
		t.Errorf("%d runs for $%.2f, want $%.2f, %v", len(kept.Runs), kept.since(at.now.Add(-month)), want, err)
	}
}

// The start of a run comes from another job, whose clock can be wrong.
func TestCostsFromTheFutureDoNotCountForYears(t *testing.T) {
	t.Parallel()
	tracker, server, at := newTracker(t)
	server.Issues = []*githubtest.Issue{{Number: 1, State: "closed", Names: []string{costLabel}, Body: `<!-- mendwire {"runs":[{"at":"2028-01-01T00:00:00Z","usd":40}]} -->`}}
	issue := server.Issues[0]
	add := func(start time.Time, want string) {
		t.Helper()
		if err := tracker.Settle(t.Context(), "", spend.Report{At: start, USD: 2}); err != nil {
			t.Fatal(err)
		}
		requireText(t, issue.Body, "Last 30 days: **$"+want+"**")
	}
	add(at.day(1_000), "42.00")
	requireText(t, issue.Body, "| 2026-12-01 06:00 | $40.00 |  |\n", "| 2026-12-01 06:00 | $2.00 |  |\n")
	at.now = at.now.AddDate(0, 0, 31)
	add(at.now, "2.00")
	at.now = at.now.AddDate(0, 0, 40)
	add(at.now, "2.00")
	if strings.Contains(issue.Body, "$40.00") {
		t.Errorf("old runs are still there:\n%s", issue.Body)
	}
}

func limited(t *testing.T, usd float64) (*Tracker, *githubtest.Server, *clock) {
	t.Helper()
	tracker, server, at := newTracker(t)
	tracker.Config.Limits.MonthlyUSD = &usd
	return tracker, server, at
}

func reserve(t *testing.T, tracker *Tracker, need spend.Need) spend.Allowance {
	t.Helper()
	allowance, err := tracker.Reserve(t.Context(), "run", need)
	if err != nil {
		t.Fatal(err)
	}
	return allowance
}

func settle(t *testing.T, tracker *Tracker, id string, made spend.Report) {
	t.Helper()
	if err := tracker.Settle(t.Context(), id, made); err != nil {
		t.Fatal(err)
	}
}

func requireMonth(t *testing.T, tracker *Tracker, wantSpent, wantOpen float64) {
	t.Helper()
	state, _, err := tracker.costs(t.Context())
	if spent, open := state.month(tracker.Now()); err != nil || spent != wantSpent || open != wantOpen {
		t.Errorf("spent $%.2f and set aside $%.2f, %v; want $%.2f and $%.2f", spent, open, err, wantSpent, wantOpen)
	}
}

func TestMoneyIsSetAsideBeforeARun(t *testing.T) {
	t.Parallel()
	tracker, server, at := limited(t, 100)
	need := spend.Need{Most: 30, One: 5}
	first := reserve(t, tracker, need)
	second := reserve(t, tracker, need)
	if first.USD != 30 || second.USD != 30 || first.ID == second.ID || second.Spent != 30 {
		t.Errorf("%+v and %+v", first, second)
	}
	requireMonth(t, tracker, 0, 60)
	requireText(t, server.Issues[0].Body, "**$60.00 of $100.00** are spent or set aside", "### Set aside", "`"+first.ID+"`")

	at.now = at.now.Add(time.Hour)
	settle(t, tracker, first.ID, spend.Report{At: at.now, USD: 4})
	settle(t, tracker, first.ID, spend.Report{At: at.now, USD: 4}) // the job ran again
	requireMonth(t, tracker, 4, 30)

	settle(t, tracker, second.ID, spend.Report{At: at.now}) // it asked nothing
	settle(t, tracker, second.ID, spend.Report{At: at.now})
	requireMonth(t, tracker, 4, 0)

	at.now = at.now.AddDate(0, 1, 0)
	requireMonth(t, tracker, 0, 0)
}

func TestNothingIsSetAsideWithoutMoney(t *testing.T) {
	t.Parallel()
	tracker, server, at := limited(t, 10)
	settle(t, tracker, "", spend.Report{At: at.now, USD: 11})
	written := server.Writes
	if allowance := reserve(t, tracker, spend.Need{Most: 30, One: 5}); allowance != (spend.Allowance{Spent: 11}) || server.Writes != written {
		t.Errorf("%+v, and %d writes", allowance, server.Writes-written)
	}
	tracker.Config.Limits.MonthlyUSD = nil
	if allowance := reserve(t, tracker, spend.Need{Most: 30, One: 5}); allowance != (spend.Allowance{Unlimited: true}) {
		t.Errorf("%+v", allowance)
	}
}

// A run that began in the last minutes of a month says a day later what it spent,
// and it cannot choose the month itself.
func TestARunCountsForTheMonthInWhichItsMoneyWasSetAside(t *testing.T) {
	t.Parallel()
	tracker, _, at := limited(t, 100)
	allowance := reserve(t, tracker, spend.Need{Most: 30, One: 5})
	settle(t, tracker, allowance.ID, spend.Report{At: at.now.AddDate(0, -2, 0), USD: 7})
	settle(t, tracker, allowance.ID, spend.Report{At: at.now.AddDate(0, -2, 0), USD: 7})
	requireMonth(t, tracker, 7, 0)
}

// GitHub takes a text that is based on an older one, so the last of two jobs wins.
// The other one must notice, and get only what is left then.
func TestTwoRunsNeverGetTheSameMoney(t *testing.T) {
	t.Parallel()
	tracker, server, at := limited(t, 40)
	other := costRecord{Open: []reserved{{costOfRun{ID: "otherother", At: at.now, USD: 30}, "eval"}}}
	text, err := other.render(tracker.Config.Limits.MonthlyUSD, at.now)
	if err != nil {
		t.Fatal(err)
	}
	overwritten := false
	server.Refuse = func(r *http.Request) bool {
		if r.Method == http.MethodGet && len(server.Issues) > 0 && !overwritten {
			server.Issues[0].Body, overwritten = text, true
		}
		return false
	}
	allowance := reserve(t, tracker, spend.Need{Most: 30, One: 5})
	if allowance.USD != 5 || allowance.Usual != 2 || allowance.Spent != 30 {
		t.Errorf("%+v", allowance)
	}
	requireMonth(t, tracker, 0, 35)

	overwritten = false
	other.settle("otherother", spend.Report{At: at.now, USD: 1}, at.now)
	if text, err = other.render(tracker.Config.Limits.MonthlyUSD, at.now); err != nil {
		t.Fatal(err)
	}
	patched := false
	server.Refuse = func(r *http.Request) bool {
		if patched && !overwritten {
			server.Issues[0].Body, overwritten = text, true
		}
		patched = patched || r.Method == http.MethodPatch
		return false
	}
	settle(t, tracker, allowance.ID, spend.Report{At: at.now, USD: 2, Jobs: jobs()[:1]})
	requireMonth(t, tracker, 3, 0)
	requireText(t, server.Issues[0].Body, "| `acme/web` | 1 |")
}

func TestAJobGivesUpWhenOthersNeverStop(t *testing.T) {
	t.Parallel()
	tracker, server, _ := limited(t, 40)
	server.Refuse = func(*http.Request) bool {
		if len(server.Issues) > 0 {
			server.Issues[0].Body = `<!-- mendwire {"runs":[]} -->`
		}
		return false
	}
	allowance, err := tracker.Reserve(t.Context(), "run", spend.Need{Most: 30, One: 5})
	if err == nil || !allowance.Missing {
		t.Errorf("%+v, %v", allowance, err)
	}
}

func jobs() []spend.Job {
	return []spend.Job{
		{Repository: "acme/web", Kind: skills.Triage, Subject: "@acme/ui", Model: "other/large", USD: 0.5, Tokens: llm.Usage{Input: 40_000, Cached: 10_000, Output: 900}},
		{Repository: "acme/web", Kind: skills.Triage, Subject: "lodash", Model: "other/large", USD: 0.3, Failed: true},
		{Repository: "acme/api", Kind: skills.Repair, Subject: "django", Model: "other/large", USD: 2},
		{Repository: "acme/api", Kind: skills.Repair, Subject: "flask", Model: "other/large", USD: 1},
		{Repository: "acme/api", Kind: skills.SecondLook, Subject: "x|y", Model: "local/free", Unknown: true},
	}
}

func TestTheIssueSaysWhereTheMoneyGoes(t *testing.T) {
	t.Parallel()
	tracker, server, at := limited(t, 4)
	settle(t, tracker, "", spend.Report{At: at.now, USD: 3.8, Jobs: jobs(), Answers: 2, Repairs: 1, LostRepairs: 1, LostUSD: 1})
	body := server.Issues[0].Body
	requireText(
		t, body, "### December 2026",
		"| `acme/api` | 3 | more than $3.00 | 0 |  | 0 |\n| `acme/web` | 2 | $0.80 | 40,000 | 25% | 900 |",
		"| `Repair` | 2 | $3.00 |", "| `local/free` | 1 | unknown |",
		"| Repair | `django` | `acme/api` | `other/large` | $2.00 |\n| Repair | `flask` |",
		"| Answers | 2 | $0.50 | $0.25 |\n| Updates with work of the agent | 1 | $2.00 | $2.00 |\n| Work without a result | 2 | $1.30 | $0.65 |",
	)
	text, err := tracker.Costs(t.Context())
	if err != nil || strings.Contains(text, "<!--") || !strings.HasPrefix(body, strings.TrimSpace(text)) {
		t.Errorf("%v\n%s", err, text)
	}
	_, digest, err := tracker.Digest(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	requireText(t, digest, "**95% of the money for AI of this month, $4.00, is used.**", "| Spent on AI this month, of $4.00 | $3.80 |")

	at.now = at.now.AddDate(0, 1, 0) // the month before stays for a while
	settle(t, tracker, "", spend.Report{At: at.now, USD: 4, Jobs: jobs()[:1]})
	requireText(t, server.Issues[0].Body, "### January 2027", "### December 2026")
	if _, digest, err = tracker.Digest(t.Context()); err != nil {
		t.Fatal(err)
	}
	requireText(t, digest, "**The money for AI of this month, $4.00, is used up.**")
	at.now = at.now.AddDate(0, 1, 0)
	settle(t, tracker, "", spend.Report{At: at.now, USD: 1, Jobs: jobs()[:1]})
	if body := server.Issues[0].Body; strings.Contains(body, "### December 2026") {
		t.Errorf("the month before the last one is still there:\n%s", body)
	}
}

// What helpers with another model did is a part of a job, and not one more.
func TestHelpersCountForTheJobOfTheirLead(t *testing.T) {
	t.Parallel()
	tracker, server, at := limited(t, 10)
	lead := spend.Job{Repository: "acme/web", Kind: skills.Triage, Subject: "lodash", Model: "other/large", USD: 0.5, Tokens: llm.Usage{Input: 1000, Output: 10}}
	helper := lead
	helper.Model, helper.USD, helper.Helpers = "other/small", 0.25, true
	other := spend.Job{Repository: "acme/web", Kind: skills.Triage, Subject: "flask", Model: "other/large", USD: 0.7}
	settle(t, tracker, "", spend.Report{At: at.now, USD: 1.45, Jobs: []spend.Job{lead, helper, other}, Answers: 2})
	body := server.Issues[0].Body
	requireText(
		t, body, "| `acme/web` | 2 | $1.45 |", "| `other/large` | 2 | $1.20 | 1000 |", "| `other/small` | 0 | $0.25 | 1000 |",
		"| Triage | `lodash` | `acme/web` | `other/large` | $0.75 |\n| Triage | `flask` |",
	)
	if strings.Contains(body, "| `lodash` | `acme/web` | `other/small` |") {
		t.Error("the helper is a job of its own")
	}
}

func TestTheIssueAboutCostsNeverGetsTooLong(t *testing.T) {
	t.Parallel()
	tracker, server, at := limited(t, 10_000)
	made := spend.Report{USD: 900}
	for i := range 300 {
		made.Jobs = append(made.Jobs, spend.Job{
			Repository: fmt.Sprintf("acme/%s%d", strings.Repeat("r", 90), i), Kind: skills.Repair, Model: strings.Repeat("<", 280) + strconv.Itoa(i),
			Subject: strings.Repeat("<&>", 100), USD: 3, Tokens: llm.Usage{Input: 1 << 39, Output: 1 << 39},
		})
	}
	for range 45 { // more than there is room for
		reserve(t, tracker, spend.Need{Most: 1, One: 1})
	}
	for month := range 2 {
		made.At = at.now.AddDate(0, month, 0)
		at.now = made.At
		settle(t, tracker, "", made)
	}
	for range 40 {
		made.At, made.Jobs = at.now.Add(time.Minute), nil
		at.now = made.At
		settle(t, tracker, "", made)
	}
	if len(server.Issues) != 1 || len(server.Issues[0].Body) > maxCosts {
		t.Errorf("%d issues, %d characters", len(server.Issues), len(server.Issues[0].Body))
	}
	requireMonth(t, tracker, 900*41, 0)
}

func TestManyNamesShareARow(t *testing.T) {
	t.Parallel()
	var rows []costRow
	for i := range 100 {
		rows = addRow(rows, fmt.Sprint("acme/", i), costRow{Jobs: 1, USD: float64(i)})
	}
	sum := 0.0
	for _, row := range rows {
		sum += row.USD
	}
	if last := rows[len(rows)-1]; len(rows) != maxRows || rows[0].USD != 99 || last.Name != otherRows || last.Jobs != 100-maxRows+1 || sum != 4950 {
		t.Errorf("%d rows for $%.2f, the last is %+v", len(rows), sum, last)
	}
}

// Without the record nobody knows what is left, so nothing may start.
func TestARecordOfCostsThatNobodyCanRead(t *testing.T) {
	t.Parallel()
	tracker, server, _ := limited(t, 10)
	server.Issues = []*githubtest.Issue{{Number: 1, State: "closed", Names: []string{costLabel}, Body: "Somebody has cleaned up here."}}
	allowance, err := tracker.Reserve(t.Context(), "run", spend.Need{Most: 1, One: 1})
	if err == nil || !allowance.Missing || !strings.Contains(err.Error(), "take the label mendwire-costs off it") {
		t.Errorf("%+v, %v", allowance, err)
	}
	if server.Writes != 0 {
		t.Error("the issue was changed")
	}
}

func TestAPersonCorrectsACost(t *testing.T) {
	t.Parallel()
	tracker, _, at := limited(t, 100)
	allowance := reserve(t, tracker, spend.Need{Most: 30, One: 5})
	for _, usd := range []float64{0, 12, 3} {
		if err := tracker.CorrectCost(t.Context(), allowance.ID, usd); err != nil {
			t.Fatal(err)
		}
		requireMonth(t, tracker, usd, 0)
	}
	settle(t, tracker, allowance.ID, spend.Report{At: at.now, USD: 9}) // the run comes later than the person
	requireMonth(t, tracker, 3, 0)
	if err := tracker.CorrectCost(t.Context(), "aaaaaaaaaa", 1); err == nil {
		t.Error("nobody noticed that there is no such run")
	}
}
