package tracker

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/marker"
	"github.com/yezz123/mendwire/internal/report"
	"github.com/yezz123/mendwire/internal/spend"
)

const (
	costLabel = "mendwire-costs"
	costTitle = "What Mendwire's agent costs"
	// costDays is how long the cost of one run stays in the issue, and maxRuns how
	// many of them have room there.
	costDays = 62
	maxRuns  = 400
	// maxOpen is how many runs can have money set aside and say nothing. The oldest
	// of more than that count as if they had spent all of it.
	maxOpen = 40
	// maxCosts is how long the text of the issue can be. GitHub accepts 65,536
	// characters.
	maxCosts = 60_000
	// costTries is how often a change is made again when another job overwrote it.
	costTries = 6
)

// costRecord holds what each run cost. It is kept in one closed issue, because
// the jobs that need it share nothing with the runs. The names in its JSON are in
// the issues of people, so they cannot change.
type costRecord struct {
	Runs []costOfRun `json:"runs"`
	// Open holds what was set aside for runs that have not said yet what they spent.
	Open []reserved `json:"open,omitempty"`
	// Months says where the money went, in this month and the one before.
	Months []costMonth `json:"months,omitempty"`
}

type costOfRun struct {
	// ID is the name of what was set aside for the run, if something was.
	ID  string    `json:"id,omitempty"`
	At  time.Time `json:"at"`
	USD float64   `json:"usd"`
}

// reserved is a part of the month's money that others must not spend.
type reserved struct {
	costOfRun
	// For says which command it is for.
	For string `json:"for"`
}

func (c *costRecord) since(start time.Time) float64 {
	sum := 0.0
	for _, run := range c.Runs {
		if !run.At.Before(start) {
			sum += run.USD
		}
	}
	return sum
}

// monthOf names the month of a time. The limit starts again with each month, in UTC.
func monthOf(at time.Time) string { return at.UTC().Format("2006-01") }

// month returns what was spent in the month of a time, and what is only set aside.
func (c *costRecord) month(now time.Time) (spent, open float64) {
	for _, run := range c.Runs {
		if monthOf(run.At) == monthOf(now) {
			spent += run.USD
		}
	}
	for _, run := range c.Open {
		if monthOf(run.At) == monthOf(now) {
			open += run.USD
		}
	}
	return spent, open
}

// add takes over the cost of a run, the newest first, and drops what is too old.
func (c *costRecord) add(made costOfRun, now time.Time) {
	c.Runs = append(c.Runs, made)
	for i, run := range c.Runs {
		if run.At.After(now) { // another job had a wrong clock; this would count for years
			c.Runs[i].At = now
		}
	}
	c.Runs = slices.DeleteFunc(c.Runs, func(run costOfRun) bool { return now.Sub(run.At) > costDays*24*time.Hour })
	slices.SortStableFunc(c.Runs, func(a, b costOfRun) int { return b.At.Compare(a.At) })
	c.fold(maxRuns)
}

// fold puts the oldest runs together until there are only so many. The sum of each
// month stays right.
func (c *costRecord) fold(most int) {
	for last := len(c.Runs) - 1; len(c.Runs) > most && last > 0; last-- {
		if monthOf(c.Runs[last-1].At) != monthOf(c.Runs[last].At) {
			continue
		}
		c.Runs[last-1].USD = spend.Round(c.Runs[last-1].USD + c.Runs[last].USD)
		c.Runs = slices.Delete(c.Runs, last, last+1)
	}
}

// reserve sets a part of the month's money aside.
func (c *costRecord) reserve(part reserved, now time.Time) {
	c.Open = append(c.Open, part) // the newest last
	for len(c.Open) > maxOpen {
		c.add(c.Open[0].costOfRun, now)
		c.Open = c.Open[1:]
	}
}

// settle replaces what was set aside under an ID, which can be empty, with what the
// run really cost. It reports whether that is news: a job can run again.
func (c *costRecord) settle(id string, made spend.Report, now time.Time) bool {
	run := costOfRun{ID: id, At: made.At.UTC().Truncate(time.Second), USD: spend.Round(made.USD)}
	waits := slices.IndexFunc(c.Open, func(part reserved) bool { return id != "" && part.ID == id })
	switch {
	case waits >= 0:
		// The run says itself when it began, and it must not count for another month.
		if began := c.Open[waits].At; run.At.Before(began) {
			run.At = began
		}
		c.Open = slices.Delete(c.Open, waits, waits+1)
	case run.USD == 0:
		return false
	case slices.ContainsFunc(c.Runs, func(known costOfRun) bool {
		return known.At.Equal(run.At) && known.ID == id || id != "" && known.ID == id && run.At.Before(known.At)
	}):
		return false
	}
	c.add(run, now)
	c.explain(made, run.At, now)
	return true
}

// correct sets what a run cost. It reports whether the run is known.
func (c *costRecord) correct(id string, usd float64, now time.Time) bool {
	if waits := slices.IndexFunc(c.Open, func(part reserved) bool { return part.ID == id }); waits >= 0 {
		run := c.Open[waits].costOfRun
		run.USD = usd
		c.Open = slices.Delete(c.Open, waits, waits+1)
		c.add(run, now)
		return true
	}
	i := slices.IndexFunc(c.Runs, func(run costOfRun) bool { return run.ID == id })
	if i >= 0 {
		c.Runs[i].USD = usd
	}
	return i >= 0
}

// render returns the text of the issue. What has no room is put together.
func (c *costRecord) render(limit *float64, now time.Time) (string, error) {
	for _, most := range []int{maxRuns, 200, 100, 50, 20} {
		c.fold(most)
		text, err := marker.Append(c.text(limit, now), c)
		if err != nil || len(text) <= maxCosts {
			return text, err
		}
	}
	c.Months = nil // only names of a strange length get here, and the sums matter more
	return marker.Append(c.text(limit, now), c)
}

// shownRuns is how many runs have a row. The record has the others.
const shownRuns = 40

func (c *costRecord) text(limit *float64, now time.Time) string {
	var out strings.Builder
	spent, open := c.month(now)
	if limit != nil {
		fmt.Fprintf(&out, "This month: **$%.2f of $%.2f** are spent%s. ", spent+open, *limit, choose(open > 0, " or set aside", ""))
	}
	fmt.Fprintf(&out, "Last 30 days: **$%.2f**. This issue is closed because nobody has to do anything. Mendwire keeps it up to date.\n", c.since(now.Add(-month)))
	for _, one := range c.Months {
		one.write(&out)
	}
	if len(c.Open) > 0 {
		out.WriteString("\n### Set aside\n\nThese runs have not said yet what they spent, so all of it counts. A run that stopped early never says it. " +
			"Then `mendwire costs settle ID DOLLARS` corrects it.\n\n| Since | For | Dollars | ID |\n| --- | --- | ---: | --- |\n")
		for _, part := range slices.Backward(c.Open) {
			fmt.Fprintf(&out, "| %s | %s | $%.2f | %s |\n", part.At.Format("2006-01-02 15:04"), report.Escape(part.For), part.USD, report.Code(part.ID))
		}
	}
	if len(c.Runs) == 0 {
		return out.String()
	}
	out.WriteString("\n### Runs\n\n| Run | Cost | ID |\n| --- | ---: | --- |\n")
	for _, run := range c.Runs[:min(len(c.Runs), shownRuns)] {
		id := ""
		if run.ID != "" {
			id = report.Code(run.ID)
		}
		fmt.Fprintf(&out, "| %s | $%.2f | %s |\n", run.At.Format("2006-01-02 15:04"), run.USD, id)
	}
	if more := len(c.Runs) - shownRuns; more > 0 {
		fmt.Fprintf(&out, "\nand %s before them.\n", report.Count(more, "run"))
	}
	return out.String()
}

func choose(condition bool, yes, no string) string {
	if condition {
		return yes
	}
	return no
}

// costs reads the record. It fails when there is one that nobody can read: without
// it, the money of a month could be spent twice.
func (t *Tracker) costs(ctx context.Context) (costRecord, *github.Issue, error) {
	name := t.Config.Tracker.Repository
	issues, err := t.GitHub.Issues(ctx, name, costLabel)
	if err != nil || len(issues) == 0 {
		return costRecord{}, nil, err
	}
	// Two jobs can make the first issue at the same time. Then the older one counts.
	slices.SortFunc(issues, func(a, b github.Issue) int { return cmp.Compare(a.Number, b.Number) })
	for _, issue := range issues {
		// A list can be a little behind, and the issue itself is not.
		fresh, err := t.GitHub.Issue(ctx, name, issue.Number)
		if err != nil {
			return costRecord{}, nil, err
		}
		var state costRecord // a new one each time: JSON fills in only what it has
		if marker.Read(fresh.Body, &state) {
			return state, &fresh, nil
		}
	}
	return costRecord{}, nil, fmt.Errorf("nobody can read what the agent has cost: the record in %s is broken. "+
		"Bring back an earlier text from the history of the issue, or take the label %s off it to begin again", issues[0].URL, costLabel)
}

// changeCosts changes the record. GitHub cannot refuse a change that is based on an
// older text, so two jobs could overwrite each other. That is why this looks again
// after a moment, and repeats a change that is gone. The function gets the record
// as it is now and reports whether it changed something. Doing it twice must not
// matter, because a change that is still there comes back unchanged.
func (t *Tracker) changeCosts(ctx context.Context, change func(*costRecord, time.Time) bool) error {
	if err := t.Check(ctx); err != nil {
		return err
	}
	for try := range costTries {
		state, issue, err := t.costs(ctx)
		if err != nil {
			return err
		}
		now := t.Now().UTC().Truncate(time.Second)
		if !change(&state, now) {
			return nil
		}
		text, err := state.render(t.Config.Limits.MonthlyUSD, now)
		if err != nil {
			return err
		}
		if err := t.writeCosts(ctx, issue, text); err != nil && (ctx.Err() != nil || !errors.Is(err, context.DeadlineExceeded)) {
			return err
		}
		select {
		// Each time a little longer, so that two jobs do not go on in step.
		case <-time.After(t.Patience * time.Duration(try+1)):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return errors.New("other jobs change the issue about the costs all the time; try again later")
}

// writeCosts gives up soon: a text that arrives late could undo what another job has
// written and checked in the meantime.
func (t *Tracker) writeCosts(ctx context.Context, issue *github.Issue, text string) error {
	if t.Patience > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, t.Patience)
		defer cancel()
	}
	name := t.Config.Tracker.Repository
	if issue == nil {
		if err := t.GitHub.EnsureLabel(ctx, name, costLabel, labelColor, "What Mendwire's agent costs"); err != nil {
			return err
		}
		created, err := t.GitHub.CreateIssue(ctx, name, costTitle, text, []string{costLabel})
		if err != nil {
			return err
		}
		issue = &created
	}
	// An earlier run may have made it and not closed it.
	return t.GitHub.UpdateIssue(ctx, name, issue.Number, github.IssueChange{Body: text, State: "closed", StateReason: "completed"})
}

// Reserve sets aside what a command may spend in this month. The command can be run
// with the result, and Settle says later what it really cost.
func (t *Tracker) Reserve(ctx context.Context, command string, need spend.Need) (spend.Allowance, error) {
	limit := t.Config.Limits.MonthlyUSD
	if limit == nil {
		return spend.Allowance{Unlimited: true}, nil
	}
	id := spend.NewID()
	var allowance spend.Allowance
	err := t.changeCosts(ctx, func(state *costRecord, now time.Time) bool {
		if slices.ContainsFunc(state.Open, func(part reserved) bool { return part.ID == id }) {
			return false
		}
		spent, open := state.month(now)
		allowance = spend.Allowance{ID: id, Spent: spent + open}
		allowance.USD, allowance.Usual = need.Of(*limit, allowance.Spent)
		if allowance.USD <= 0 {
			allowance.ID = ""
			return false
		}
		state.reserve(reserved{costOfRun{ID: id, At: now, USD: allowance.USD}, command}, now)
		return true
	})
	if err != nil {
		return spend.Allowance{Missing: true}, err
	}
	return allowance, nil
}

// Settle remembers what the agent cost in a run, and gives back what was set aside
// for it under an ID. Without one, the run only counts. Doing it again for the same
// run changes nothing.
func (t *Tracker) Settle(ctx context.Context, id string, made spend.Report) error {
	if made.USD <= 0 && id == "" {
		return nil
	}
	if now := t.Now(); made.At.After(now) { // the clock of the other job is wrong
		made.At = now
	}
	return t.changeCosts(ctx, func(state *costRecord, now time.Time) bool { return state.settle(id, made, now) })
}

// CorrectCost sets what a run cost, for a person who knows better.
func (t *Tracker) CorrectCost(ctx context.Context, id string, usd float64) error {
	known, done := false, false
	err := t.changeCosts(ctx, func(state *costRecord, now time.Time) bool {
		if done && slices.ContainsFunc(state.Runs, func(run costOfRun) bool { return run.ID == id && run.USD == usd }) {
			return false
		}
		done = state.correct(id, usd, now)
		known = known || done
		return done
	})
	if err == nil && !known {
		return fmt.Errorf("the issue about the costs knows no run %q", id)
	}
	return err
}

// Costs says in Markdown what the agent cost, and for what.
func (t *Tracker) Costs(ctx context.Context) (string, error) {
	state, issue, err := t.costs(ctx)
	if err != nil {
		return "", err
	}
	if issue == nil {
		return "The agent has cost nothing yet, or nobody has published a run.\n", nil
	}
	return state.text(t.Config.Limits.MonthlyUSD, t.Now().UTC()), nil
}

// costRows are the rows of the weekly summary about money.
func (t *Tracker) costRows(state *costRecord, now time.Time) string {
	var out strings.Builder
	if cost := state.since(now.Add(-month)); cost > 0 {
		fmt.Fprintf(&out, "| Cost of the agent, last 30 days | $%.2f |\n", cost)
	}
	limit := t.Config.Limits.MonthlyUSD
	if limit == nil {
		return out.String()
	}
	spent, open := state.month(now)
	fmt.Fprintf(&out, "| Spent on AI this month, of $%.2f | $%.2f |\n", *limit, spent)
	if open > 0 {
		fmt.Fprintf(&out, "| Set aside for runs that have not said what they spent | $%.2f |\n", open)
	}
	return out.String()
}

// moneyNotice is the first line of the weekly summary when little money is left.
func (t *Tracker) moneyNotice(state *costRecord, now time.Time) string {
	limit := t.Config.Limits.MonthlyUSD
	if limit == nil {
		return ""
	}
	spent, open := state.month(now)
	switch used := spent + open; {
	case used >= *limit:
		return fmt.Sprintf("**The money for AI of this month, $%.2f, is used up.** No job of the agent starts before the next month. Checks, updates and issues go on.\n\n", *limit)
	case used >= *limit*spend.Nearly:
		return fmt.Sprintf("**%.0f%% of the money for AI of this month, $%.2f, is used.** The rest is only for urgent vulnerabilities, and for what people ask in an issue.\n\n", 100*used / *limit, *limit)
	}
	return ""
}
