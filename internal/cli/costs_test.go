package cli

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/agent"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/githubtest"
	"github.com/yezz123/mendwire/internal/grade"
	"github.com/yezz123/mendwire/internal/tracker"
)

// monthlyApp is a central repository with a limit for each month, in which every
// answer costs a dollar.
type monthlyApp struct {
	*testApp
	claude    *fakeClaude
	hub       *githubtest.Server
	variables map[string]string
	config    string
	results   string
}

func newMonthlyApp(t *testing.T, limits string) *monthlyApp {
	t.Helper()
	app := &monthlyApp{testApp: newApp(t), claude: &fakeClaude{answer: saysAffected, cost: 1}, hub: githubtest.New(t)}
	app.Runner, app.Endpoints.Clone, app.Endpoints.GitHub = app.claude, origin(t)+"/", app.hub.URL()
	app.variables = map[string]string{"CI": "true", "GITHUB_TOKEN": githubtest.Token, agent.KeyVariable: "test", tryVariable: "1"}
	app.Getenv = environment(app.variables)
	app.config = settings(t, "version: 1\nsources: {vendor: false}\nrepositories:\n  - name: acme/web\ntracker: {repository: acme/security}\ntriage: {mode: suggest, max_budget_usd: 3, max_question_usd: 2}\n"+limits)
	app.results = filepath.Join(t.TempDir(), "results")
	return app
}

// reserve returns what a workflow keeps of `mendwire costs reserve`.
func (a *monthlyApp) reserve(purpose string) string {
	a.t.Helper()
	a.do(ExitOK, "costs", "reserve", "--for", purpose, "-c", a.config)
	text := strings.TrimSpace(a.stdout.String())
	if strings.ContainsAny(text, " \n") {
		a.t.Fatalf("this is more than an allowance: %q", text)
	}
	return text
}

func (a *monthlyApp) run(allowance string) string {
	a.t.Helper()
	args := []string{"run", "-c", a.config, "-o", a.results}
	if allowance != "" {
		args = append(args, "--allowance", allowance)
	}
	return a.do(ExitOK, args...)
}

func (a *monthlyApp) asked(want int) {
	a.t.Helper()
	if got := len(a.claude.prompts); got != want {
		a.t.Errorf("%d questions, want %d", got, want)
	}
}

func TestTheLimitForAMonth(t *testing.T) {
	t.Parallel()
	app := newMonthlyApp(t, "limits: {monthly_usd: 5}\n")
	allowance := app.reserve("run")
	contains(t, app.do(ExitOK, "costs", "-c", app.config), "**$2.50 of $5.00** are spent or set aside", "| mendwire run | $2.50 |")
	contains(t, app.run(allowance), "The agent cost $1.00.")
	app.asked(1)
	app.do(ExitOK, "publish", "-c", app.config, "-i", app.results, "--allowance", allowance)
	contains(t, app.do(ExitOK, "costs", "-c", app.config), "**$1.00 of $5.00** are spent.", "| `acme/web` | 1 | $1.00 |", "| Triage | `left-pad` | `acme/web` |", "| Answers | 1 | $1.00 | $1.00 |")

	// Everything else goes on without money, and says so.
	app.variables[tryVariable] = "2"
	contains(t, app.run(allowance), "1 job for the agent did not start, because this job ran again", "| acme/web | 0 | 1 |")
	contains(t, app.run(""), "nobody has set aside a part of this month's money")
	contains(t, app.run("missing"), "nobody has set aside a part of this month's money")
	app.asked(1)

	app.do(ExitOK, "costs", "settle", strings.Split(allowance, ":")[0], "4.99", "-c", app.config)
	allowance = app.reserve("run")
	contains(t, app.run(allowance), "**$4.99 of the $5.00 for AI this month** were spent or set aside", "what is left of this month's money for AI is kept for urgent vulnerabilities")
	app.do(ExitOK, "publish", "-c", app.config, "-i", app.results, "--allowance", allowance)
	app.asked(1)
	contains(t, app.do(ExitOK, "costs", "-c", app.config), "**$4.99 of $5.00** are spent.")
	if len(app.hub.Issues) != 2 {
		t.Errorf("%d issues, want the one about the costs and the one about left-pad", len(app.hub.Issues))
	}
}

// A run that fails at once has spent nothing, and the next one needs the money.
func TestARunThatCannotStartGivesTheMoneyBack(t *testing.T) {
	t.Parallel()
	app := newMonthlyApp(t, "limits: {monthly_usd: 5}\n")
	allowance := app.reserve("run")
	delete(app.variables, agent.KeyVariable)
	contains(t, app.do(ExitError, "run", "-c", app.config, "-o", app.results, "--allowance", allowance), "triage is on but cannot run")
	app.do(ExitOK, "publish", "-c", app.config, "-i", app.results, "--allowance", allowance)
	contains(t, app.do(ExitOK, "costs", "-c", app.config), "**$0.00 of $5.00** are spent.")
	if len(app.hub.Issues) != 1 {
		t.Errorf("%d issues", len(app.hub.Issues))
	}
}

func TestWithoutALimitForTheMonthNothingIsSetAside(t *testing.T) {
	t.Parallel()
	app := newMonthlyApp(t, "")
	allowance := app.reserve("run")
	if allowance != "unlimited" || app.hub.Writes != 0 {
		t.Errorf("%q, and %d writes", allowance, app.hub.Writes)
	}
	app.run(allowance)
	app.run("")
	app.asked(2)
}

// A person decides what is urgent, so an answer may cost what is kept for that.
func TestAnIssueAndTheLimitForAMonth(t *testing.T) {
	t.Parallel()
	app := newMonthlyApp(t, "limits: {monthly_usd: 5}\n")
	ask := func() (issue *githubtest.Issue) {
		issue = &githubtest.Issue{Title: "Is left-pad a problem?", Names: []string{tracker.TriageLabel}}
		app.hub.Issues = append(app.hub.Issues, issue)
		issue.Number = len(app.hub.Issues)
		allowance, number := app.reserve("issue"), string(rune('0'+issue.Number))
		app.do(ExitOK, "triage", "--issue", number, "-c", app.config, "-o", app.results, "--allowance", allowance)
		app.do(ExitOK, "publish", "--issue", number, "-c", app.config, "-i", app.results, "--allowance", allowance)
		return issue
	}
	app.claude.cost = 1.9
	for range 2 {
		contains(t, ask().Comments[0].Body, "acme/web: affected")
	}
	contains(t, app.do(ExitOK, "costs", "-c", app.config), "**$3.80 of $5.00** are spent.")
	app.claude.cost = 1.2
	contains(t, ask().Comments[0].Body, "acme/web: affected")
	contains(t, ask().Comments[0].Body, "the money for AI of this month is used up", "1 more vulnerability got no answer.")
	app.asked(3)
}

// An eval gets all that it may cost, or it does not start.
func TestAnEvalAndTheLimitForAMonth(t *testing.T) {
	t.Parallel()
	configPath, hosting := evalCentral(t)
	change(t, configPath, "repositories:", "limits: {monthly_usd: 20}\nrepositories:")
	app, hub, output := newApp(t), githubtest.New(t), t.TempDir()
	app.Endpoints = Endpoints{Clone: hosting, GitHub: hub.URL()}
	app.Getenv = environment(map[string]string{"GITHUB_TOKEN": githubtest.Token})
	measure := func(want int, allowance ...string) string {
		t.Helper()
		return app.do(want, append([]string{"eval", "-c", configPath, "--output", output}, allowance...)...)
	}
	reserve := func() string {
		t.Helper()
		app.do(ExitOK, "costs", "reserve", "--for", "eval-weekly", "-c", configPath)
		return strings.TrimSpace(app.stdout.String())
	}
	contains(t, measure(ExitError), "the eval did not start: it can cost $10.00, and nobody has set aside a part of this month's money")

	first := reserve()
	contains(t, app.do(ExitOK, "costs", "-c", configPath), "**$10.00 of $20.00** are spent or set aside")
	contains(t, measure(ExitError, "--allowance", reserve()), "the eval did not start: it can cost $10.00, and the money for AI of this month is used up")
	measure(ExitOK, "--allowance", first)

	made := weekly("acme/one", grade.Counts{Same: 2})
	made.Started = time.Now().UTC()
	made.Repositories[0].Slots[0].CostUSD = 3.5
	app.do(ExitOK, "eval", "report", "-c", configPath, "--input", writeEval(t, made), "--allowance", first)
	contains(t, app.do(ExitOK, "costs", "-c", configPath), "**$3.50 of $20.00** are spent.", "| Eval | `single` | `acme/one` | `test/m` | $3.50 |")

	// One that cannot start gives the money back.
	third := reserve()
	change(t, configPath, `url: "http://127.0.0.1:1"`, `url: "http://127.0.0.1:1", key: SHOP_KEY`)
	change(t, configPath, "arms: [always-not-sure]", "arms: [no-code]")
	contains(t, measure(ExitError, "--allowance", third), "SHOP_KEY is not set")
	contains(t, app.do(ExitOK, "eval", "report", "-c", configPath, "--input", output, "--allowance", third), "Nothing to post: the eval did not start")
	contains(t, app.do(ExitOK, "costs", "-c", configPath), "**$3.50 of $20.00** are spent.")
}

func TestCostsRefusesWhatItCannotUse(t *testing.T) {
	t.Parallel()
	app := newMonthlyApp(t, "limits: {monthly_usd: 5}\n")
	for want, args := range map[string][]string{
		"--for must be one of: run, issue, eval-weekly": {"reserve", "--for", "eval-daily"},
		`required flag(s) "for" not set`:                {"reserve"},
		`"lots" is no amount of dollars`:                {"settle", "abcdefghij", "lots"},
		`"-1" is no amount`:                             {"settle", "--", "abcdefghij", "-1"},
		`"NaN" is no amount`:                            {"settle", "abcdefghij", "NaN"},
		`"x" is not the ID of a run`:                    {"settle", "x", "1"},
		`knows no run "abcdefghij"`:                     {"settle", "abcdefghij", "1"},
	} {
		contains(t, app.do(ExitError, append([]string{"costs", "-c", app.config}, args...)...), want)
	}
	contains(t, app.do(ExitError, "run", "-c", app.config, "--allowance", "5"), "--allowance must be what `mendwire costs reserve` prints")
	contains(t, app.do(ExitError, "publish", "-c", app.config, "--allowance", "5"), "--allowance must be what `mendwire costs reserve` prints")
	if app.hub.Writes != 0 {
		t.Errorf("%d writes", app.hub.Writes)
	}
}

// The search for missing access checks has a limit of its own, on top of the others.
func TestTheLimitForAMonthKnowsAccessChecks(t *testing.T) {
	t.Parallel()
	cfg := config.Default()
	cfg.Mode, cfg.Triage.Mode, cfg.Triage.MaxBudgetUSD, cfg.AccessChecks.MaxBudgetUSD = config.ModeReport, config.TriageSuggest, 3, 4
	for enabled, want := range map[bool]float64{false: 3, true: 7} {
		cfg.AccessChecks.Enabled = enabled
		if need, err := needOf(cfg, "run"); err != nil || need.Most != want {
			t.Errorf("enabled %t: %+v, %v", enabled, need, err)
		}
	}
}
