package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/githubtest"
	"github.com/yezz123/mendwire/internal/gittest"
	"github.com/yezz123/mendwire/internal/marker"
	"github.com/yezz123/mendwire/internal/plan"
	"github.com/yezz123/mendwire/internal/proposal"
	"github.com/yezz123/mendwire/internal/scan"
	"github.com/yezz123/mendwire/internal/scanner"
	"github.com/yezz123/mendwire/internal/spend"
	"github.com/yezz123/mendwire/internal/steer"
	"github.com/yezz123/mendwire/internal/triage"
)

// opengrep finds every line of JavaScript that puts input into a command for the
// database, in the files that the real one reads.
type opengrep struct{ leaks }

func (o opengrep) Run(ctx context.Context, command execx.Command) (string, error) {
	line := command.String()
	switch {
	case strings.Contains(line, "docker build "):
		_, err := io.WriteString(command.Stdout, "sha256:5a1e0f2b\n")
		return "", err
	case !strings.Contains(line, "sha256:5a1e0f2b scan "):
		return o.leaks.Run(ctx, command)
	}
	var dir string
	for _, arg := range command.Args {
		if _, mount, found := strings.Cut(arg, `"source=`); found {
			dir, _, _ = strings.Cut(mount, `"`)
		}
	}
	type place struct {
		Rule  string         `json:"check_id"`
		Path  string         `json:"path"`
		Start map[string]int `json:"start"`
	}
	report := struct {
		Results []place  `json:"results"`
		Errors  []string `json:"errors"`
		Paths   struct{} `json:"paths"`
	}{Results: []place{}, Errors: []string{}}
	err := filepath.WalkDir(dir, func(path string, _ os.DirEntry, err error) error {
		name, _ := filepath.Rel(dir, path)
		if err != nil || filepath.Ext(name) != ".js" || scanner.LeavesOut(name) {
			return err
		}
		text, err := os.ReadFile(path)
		for i, line := range strings.Split(string(text), "\n") {
			for part, rule := range map[string]string{"${request": "javascript-sql-injection", "exec(request": "javascript-command-injection"} {
				if strings.Contains(line, part) {
					report.Results = append(report.Results, place{rule, "/src/" + name, map[string]int{"line": i + 1}})
				}
			}
		}
		return err
	})
	if err != nil {
		return "", err
	}
	return "", json.NewEncoder(command.Stdout).Encode(report)
}

const (
	unsafe = "function find(request) {\n  return db.query(`SELECT * FROM shoes WHERE id = ${request.query.id}`)\n}\n"
	safe   = "function find(request) {\n  return db.query('SELECT * FROM shoes WHERE id = $1', [request.query.id])\n}\n"
	// hidden is as unsafe as before, and the rule does not see it.
	hidden = "function find(request) {\n  const id = request.query.id\n  return db.query('SELECT * FROM shoes WHERE id = ' + id)\n}\n"
	// showsIt fails for both of the unsafe ones.
	showsIt = "grep -q 'id = \\$1' shop.js || { echo 'input reaches the database'; exit 1; }\n"
)

// turn is what the agent does in one run.
type turn map[string]string

// repairing runs Mendwire on a project with a mistake. The agent takes the turns.
func repairing(t *testing.T, hub *githubtest.Server, memory *Memory, change func(*config.Config), turns ...turn) (bundle.CodeRepair, string, *tools) {
	t.Helper()
	return repairingFor(t, nil, hub, memory, change, turns...)
}

func repairingFor(t *testing.T, purse *spend.Purse, hub *githubtest.Server, memory *Memory, change func(*config.Config), turns ...turn) (bundle.CodeRepair, string, *tools) {
	t.Helper()
	return repairingWith(t, func(p *Pipeline) {
		p.Memory, p.Agent.Purse = memory, purse
		if hub != nil {
			p.GitHub = hub.Client()
		}
	}, change, turns...)
}

func repairingWith(t *testing.T, adjust func(*Pipeline), change func(*config.Config), turns ...turn) (bundle.CodeRepair, string, *tools) {
	t.Helper()
	var asked atomic.Int32
	fake := &tools{claude: func(dir string) (string, error) {
		at := int(asked.Add(1)) - 1
		if at >= len(turns) {
			t.Errorf("the agent ran %d times", at+1)
			return `{"subtype":"success","result":"Nothing."}`, nil
		}
		for name, text := range turns[at] {
			gittest.Write(t, dir, name, text)
		}
		return `{"subtype":"success","result":"Step ` + string(rune('1'+at)) + `.","total_cost_usd":0.25}`, nil
	}}
	settings := config.Scanners{Gitleaks: true, Opengrep: true, FixCode: true}
	got, dir := runWith(t, fake, func(cfg *config.Config) {
		cfg.Triage.Mode, cfg.Scanners, cfg.Limits.AgentRuns = config.TriageSuggest, settings, 6
		cfg.Repositories[0].Test = []string{"for file in tests/*.sh; do sh $file || exit 1; done"}
		if change != nil {
			change(cfg)
		}
	}, func(p *Pipeline) {
		p.Engine = &scan.Engine{}
		p.Scanner = &scanner.Scanner{Runner: opengrep{"[]"}, Config: settings}
		p.Judge = &triage.Judge{Asker: &codeJudge{}, Budget: triage.NewBudget(5), Now: time.Now}
		adjust(p)
		clone := p.CloneURL
		p.CloneURL = func(name string) string {
			dir := clone(name)
			gittest.Write(t, dir, "shop.js", unsafe)
			gittest.Write(t, dir, "tests/old.sh", "grep -q function shop.js\n")
			gittest.Commit(t, dir)
			return dir
		}
	})
	if len(got.CodeRepairs) != 1 {
		t.Fatalf("repairs %+v of %+v, judged %+v, error %q", got.CodeRepairs, got.Weaknesses, got.Judged, got.Error)
	}
	if want := int(asked.Load()); len(turns) != want {
		t.Errorf("the agent took %d of %d turns", want, len(turns))
	}
	return got.CodeRepairs[0], dir, fake
}

func TestAMistakeGetsATestAndARepair(t *testing.T) {
	t.Parallel()
	got, dir, fake := repairing(t, nil, LoadMemory(""), nil, turn{"tests/new.sh": showsIt}, turn{"shop.js": safe})
	if got.Skipped != "" || got.Patch == "" || !slices.Equal(got.Tests, []string{"tests/new.sh"}) || !slices.Equal(got.Lines, []int{2}) {
		t.Fatalf("repair = %+v", got)
	}
	if !strings.Contains(got.Output, "input reaches the database") || got.Agent.CostUSD != 0.5 || !got.Agent.Changed || got.Agent.Summary != "Step 2.\nStep 1." {
		t.Errorf("output %q, agent %+v", got.Output, got.Agent)
	}
	text, err := os.ReadFile(filepath.Join(dir, got.Patch))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"+++ b/tests/new.sh", "+  return db.query('SELECT * FROM shoes WHERE id = $1', [request.query.id])"} {
		if !strings.Contains(string(text), want) {
			t.Errorf("the patch lacks %q:\n%s", want, text)
		}
	}
	if !strings.Contains(fake.prompts[0], "tests/*.sh") || !strings.Contains(fake.prompts[1], "input reaches the database") {
		t.Errorf("the agent does not know how to test, or why the test fails:\n%s", strings.Join(fake.prompts, "\n---\n"))
	}
}

func TestOnlyARealRepairIsKept(t *testing.T) {
	t.Parallel()
	test := turn{"tests/new.sh": showsIt}
	for name, tt := range map[string]struct {
		turns []turn
		want  string
	}{
		"the test passes before":      {[]turn{{"tests/new.sh": "true\n"}, {"tests/new.sh": "true\n"}}, "does not show the mistake"},
		"the test is no test":         {[]turn{{"check.sh": showsIt}, {"check.sh": showsIt}}, "only new files with the name of a test"},
		"an old test changes":         {[]turn{{"tests/old.sh": "exit 1\n"}, {"tests/old.sh": "exit 1\n"}}, "only new files with the name of a test"},
		"no test":                     {[]turn{{}}, "wrote no test"},
		"no change":                   {[]turn{test, {}}, "found no safe repair"},
		"only hidden from Opengrep":   {[]turn{test, {"shop.js": hidden}, {"shop.js": hidden}}, "the tests fail with the change"},
		"still there":                 {[]turn{test, {"shop.js": "// better\n" + unsafe}, {"shop.js": "// better\n" + unsafe}}, "still finds the mistake"},
		"moved to another file":       {[]turn{test, {"shop.js": "function no() {}\n", "db.js": unsafe}, {"shop.js": "function no() {}\n", "db.js": unsafe}}, "still finds the mistake"},
		"moved where nobody looks":    {[]turn{test, {"shop.js": safe, "vendor/db.js": unsafe}, {"shop.js": safe, "testdata/db.js": unsafe}}, "must not touch"},
		"another mistake":             {[]turn{test, {"shop.js": safe + "exec(request.body)\n"}, {"shop.js": safe + "exec(request.body)\n"}}, "brings in another mistake"},
		"breaks another test":         {[]turn{test, {"shop.js": "const sql = 'id = $1'\n"}, {"shop.js": "const sql = 'id = $1'\n"}}, "the tests fail with the change"},
		"changes the new test":        {[]turn{test, {"shop.js": hidden, "tests/new.sh": "true\n"}, {"shop.js": safe, "tests/new.sh": "true\n"}}, "has to stay as it is"},
		"changes an old test":         {[]turn{test, {"shop.js": safe, "tests/old.sh": "true\n"}, {"shop.js": safe, "tests/more.sh": "true\n"}}, "must not touch"},
		"changes a protected file":    {[]turn{test, {"shop.js": safe, ".github/workflows/ci.yml": "on: push\n"}, {"shop.js": safe, ".npmrc": "x=1\n"}}, "must not touch"},
		"changes a list of packages":  {[]turn{test, {"shop.js": safe, "package.json": "{}\n"}, {"shop.js": safe, "package-lock.json": "{}\n"}}, "must not touch"},
		"the second change is better": {[]turn{test, {"shop.js": hidden}, {"shop.js": safe}}, ""},
		"the second test is better":   {[]turn{{"tests/new.sh": "true\n"}, test, {"shop.js": safe}}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, dir, _ := repairing(t, nil, LoadMemory(""), nil, tt.turns...)
			if tt.want == "" {
				if got.Skipped != "" || got.Patch == "" {
					t.Errorf("repair = %+v", got)
				}
				return
			}
			patches, _ := filepath.Glob(filepath.Join(dir, "*.patch"))
			if !strings.Contains(got.Skipped, tt.want) || got.Patch != "" || got.Agent.Changed || len(patches) > 0 {
				t.Errorf("repair = %+v, patches %q", got, patches)
			}
			if got.Agent.CostUSD != 0.25*float64(len(tt.turns)) {
				t.Errorf("cost $%.2f", got.Agent.CostUSD)
			}
		})
	}
}

func TestWhenNobodyRepairsAMistake(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		change func(*config.Config)
		want   string
	}{
		"no tests":        {func(c *config.Config) { c.Repositories[0].Test = nil }, "no test command"},
		"failing tests":   {func(c *config.Config) { c.Repositories[0].Test = []string{"false"} }, "fail without any change"},
		"too few runs":    {func(c *config.Config) { c.Limits.AgentRuns = 1 }, "limits.agent_runs"},
		"no pull request": {func(c *config.Config) { c.Limits.PullRequests = 0 }, "limits.pull_requests"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got, _, _ := repairing(t, nil, LoadMemory(""), tt.change); !strings.Contains(got.Skipped, tt.want) || got.Patch != "" {
				t.Errorf("repair = %+v", got)
			}
		})
	}
}

func TestARepairIsNotPaidForTwice(t *testing.T) {
	t.Parallel()
	repair := bundle.CodeRepair{Rule: "javascript-sql-injection", File: "shop.js", Lines: []int{2}}
	body := func(places int) string {
		text, err := marker.Append("A repair.", proposal.Batch{Head: "c1", Repairs: map[string]int{proposal.CodeKey(repair): places}})
		if err != nil {
			t.Fatal(err)
		}
		return text
	}
	conflict := false
	pull := func(state, head, text string, mergeable *bool) github.PullRequest {
		made := github.PullRequest{Number: 1, URL: "https://github.com/acme/web/pull/1", State: state, Body: text, Mergeable: mergeable}
		made.Head.SHA, made.Head.Ref, made.Head.Label = head, proposal.CodeBranch(repair), "acme:"+proposal.CodeBranch(repair)
		return made
	}
	work := []turn{{"tests/new.sh": showsIt}, {"shop.js": safe}}
	for name, tt := range map[string]struct {
		pull  github.PullRequest
		turns []turn
		want  string
	}{
		"open":                   {pull("open", "c1", body(1), nil), nil, "a pull request is open"},
		"open with a conflict":   {pull("open", "c1", body(1), &conflict), work, ""},
		"open, and a new place":  {pull("open", "c1", body(0), nil), work, ""},
		"changed by a person":    {pull("open", "c2", body(1), nil), nil, proposal.Edited.Settled()},
		"closed":                 {pull("closed", "c1", body(1), nil), nil, "was closed"},
		"closed, without record": {pull("closed", "c1", "A repair.", nil), nil, "was closed"},
		"closed, and now more":   {pull("closed", "c1", body(0), nil), work, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			hub := githubtest.New(t)
			hub.Pulls = append(hub.Pulls, &tt.pull)
			if got, _, _ := repairing(t, hub, LoadMemory(""), nil, tt.turns...); !strings.Contains(got.Skipped, tt.want) || (got.Patch != "") != (tt.want == "") {
				t.Errorf("repair = %+v", got)
			}
		})
	}
	t.Run("the agent failed", func(t *testing.T) {
		t.Parallel()
		memory := LoadMemory("")
		repairing(t, nil, memory, nil, turn{})
		if got, _, _ := repairing(t, nil, memory, nil); !strings.Contains(got.Skipped, "less than a week ago") {
			t.Errorf("repair = %+v", got)
		}
	})
	t.Run("a public repository has no pull request", func(t *testing.T) {
		t.Parallel()
		hub, memory := githubtest.New(t), LoadMemory("")
		hub.Private = false
		repairing(t, hub, memory, nil, work...)
		if got, _, _ := repairing(t, hub, memory, nil); !strings.Contains(got.Skipped, "less than 30 days ago") {
			t.Errorf("repair = %+v", got)
		}
	})
	t.Run("GitHub does not answer", func(t *testing.T) {
		t.Parallel()
		hub := githubtest.New(t)
		hub.Refuse = func(r *http.Request) bool { return strings.HasSuffix(r.URL.Path, "/pulls") }
		if got, _, _ := repairing(t, hub, LoadMemory(""), nil); !strings.Contains(got.Skipped, "could not say") {
			t.Errorf("repair = %+v", got)
		}
	})
}

// shops is a project with one mistake in each file, and a test for all of them.
func shops(t *testing.T, dir string, files ...string) {
	t.Helper()
	for _, name := range files {
		gittest.Write(t, dir, name, unsafe)
	}
	gittest.Write(t, dir, "tests/old.sh", "grep -q function shop.js\n")
	gittest.Commit(t, dir)
}

// A repair is paid for as soon as it is there, so it outlives a run that somebody
// stops.
func TestAStoppedRunKeepsTheRepairsOfTheCode(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		change func(*work)
		again  bool // whether the agent has to repair it again
	}{
		"as it was":             {nil, false},
		"without its test":      {func(w *work) { w.Tests = nil }, true},
		"with a missing test":   {func(w *work) { w.Tests = append(w.Tests, "tests/gone.sh") }, true},
		"with a changed patch":  {func(w *work) { w.Patch = []byte(strings.ReplaceAll(string(w.Patch), "[request", "[ request")) }, false},
		"with an unsafe change": {func(w *work) { w.Patch = []byte(strings.ReplaceAll(string(w.Patch), "= $1'", "= ${request")) }, true},
		"that is no patch":      {func(w *work) { w.Patch = []byte("junk") }, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx, stop := context.WithCancel(t.Context())
			repair := func(file string) []turn {
				return []turn{{"tests/" + file + ".sh": strings.ReplaceAll(showsIt, "shop.js", file)}, {file: safe}}
			}
			turns := slices.Concat(repair("a.js"), []turn{nil}, repair("shop.js")) // nil stops the run
			if tt.again {
				turns = slices.Insert(turns, 3, repair("a.js")...)
			}
			asked := 0
			fake := &tools{claude: func(dir string) (string, error) {
				if asked++; asked > len(turns) {
					return "", errors.New("the agent ran too often")
				}
				if turns[asked-1] == nil {
					stop()
					return "", errors.New("killed")
				}
				for name, text := range turns[asked-1] {
					gittest.Write(t, dir, name, text)
				}
				return `{"subtype":"success","result":"Done.","total_cost_usd":0.25}`, nil
			}}
			settings := config.Scanners{Gitleaks: true, Opengrep: true, FixCode: true}
			got, _ := runWith(t, fake, func(cfg *config.Config) {
				cfg.Triage.Mode, cfg.Scanners, cfg.Limits.AgentRuns = config.TriageSuggest, settings, 6
				cfg.Repositories[0].Test = []string{"for file in tests/*.sh; do sh $file || exit 1; done"}
			}, func(p *Pipeline) {
				shops(t, p.CloneURL("acme/web"), "a.js", "shop.js")
				p.Engine = &scan.Engine{}
				p.Scanner = &scanner.Scanner{Runner: opengrep{"[]"}, Config: settings}
				p.Judge = &triage.Judge{Asker: &codeJudge{}, Budget: triage.NewBudget(5), Now: time.Now}
				path := filepath.Join(t.TempDir(), "memory.json")
				p.Memory = LoadMemory(path)
				if _, err := p.Run(ctx, t.TempDir()); !errors.Is(err, context.Canceled) {
					t.Fatalf("the stopped run ends with %v", err)
				}
				p.Memory = LoadMemory(path)
				if len(p.Memory.state.Works) != 1 {
					t.Fatalf("the stopped run saved %+v", p.Memory.state)
				}
				for key, saved := range p.Memory.state.Works {
					if tt.change != nil {
						tt.change(&saved)
					}
					p.Memory.state.Works[key] = saved
				}
			})
			if len(got.CodeRepairs) != 2 || asked != len(turns) {
				t.Fatalf("the agent ran %d times, want %d: %+v", asked, len(turns), got.CodeRepairs)
			}
			first, cost := got.CodeRepairs[0], 0.0
			if tt.again {
				cost = 0.5
			}
			if first.Patch == "" || !slices.Equal(first.Tests, []string{"tests/a.js.sh"}) || first.Output == "" || first.Agent.CostUSD != cost || got.CodeRepairs[1].Patch == "" {
				t.Errorf("repairs = %+v, agent %+v", got.CodeRepairs, first.Agent)
			}
		})
	}
}

func TestARepairOfTheCodeCanNeedAYes(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		approved []string
		turns    []turn
	}{
		"without one": {nil, nil},
		"with one":    {[]string{"repair-code:acme/web:shop.js"}, []turn{{"tests/new.sh": showsIt}, {"shop.js": safe}}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			control, memory := steer.New(false), LoadMemory("")
			control.AskFirst(steer.Rules{Kinds: []steer.Kind{steer.RepairCode}, Approved: tt.approved})
			got, _, _ := repairingWith(t, func(p *Pipeline) { p.Memory, p.Steer = memory, control }, nil, tt.turns...)
			if tt.approved != nil {
				if got.Patch == "" {
					t.Errorf("repair = %+v", got)
				}
				return
			}
			want := steer.Held{Kind: steer.RepairCode, Repository: "acme/web", Subject: "shop.js", MostUSD: 8, Why: steer.NeedsYes}
			if held := control.Held(); len(held) != 1 || held[0] != want || !strings.Contains(got.Skipped, "needs the yes of a person") || len(memory.state.Failed) > 0 {
				t.Errorf("held %+v, repair = %+v", held, got)
			}
		})
	}
}

func TestThePlanDecidesAboutRepairsOfTheCode(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		leaveOut     bool
		state        string
		cost         float64
		skipped      string
		result, why  string
		asked, ready int
	}{
		"first":    {false, "lead, done", 0.5, "", "ready: 1", "It is open to everybody.", 2, 1},
		"left out": {true, "lead, left out", 0, "the plan of this run has no more money for it", "not tried: 1", "It can wait.", 0, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			asked := 0
			claude := func(dir string) (string, error) {
				if asked++; asked == 1 {
					gittest.Write(t, dir, "tests/new.sh", showsIt)
				} else {
					gittest.Write(t, dir, "shop.js", safe)
				}
				return `{"subtype":"success","result":"Done.","total_cost_usd":0.25}`, nil
			}
			var offered plan.Offered
			planner := &planning{plan: func(offer plan.Offer) (plan.Reply, error) {
				index := slices.IndexFunc(offer.Jobs, func(job plan.Offered) bool { return job.Kind == plan.Repairs })
				if index < 0 {
					t.Fatalf("no repairs in %+v", offer.Jobs)
				}
				offered = offer.Jobs[index]
				choice := []plan.Choice{{Number: offered.Number, USD: 0.1, Why: tt.why}}
				if tt.leaveOut {
					return plan.Reply{LeftOut: choice}, nil
				}
				return plan.Reply{Jobs: choice}, nil
			}}
			settings := config.Scanners{Gitleaks: true, Opengrep: true, FixCode: true}
			result := led{uses: map[string][]string{"acme/web": {"ui-1", "ui-2"}}, money: 1.2, planner: planner, claude: claude, change: func(cfg *config.Config) {
				cfg.Mode, cfg.Agent.Enabled, cfg.Scanners = config.ModePullRequest, true, settings
				cfg.Repositories[0].Test = []string{"for file in tests/*.sh; do sh $file || exit 1; done"}
			}, adjust: func(p *Pipeline) {
				shops(t, p.CloneURL("acme/web"), "shop.js")
				p.Scanner = &scanner.Scanner{Runner: opengrep{"[]"}, Config: settings}
				p.Judge = &triage.Judge{Asker: &codeJudge{}, Budget: p.Triager.Budget, Now: time.Now}
				p.Memory = LoadMemory("")
			}}.run(t, &asking{})
			most := config.Default().Agent.MaxBudgetUSD
			if offered.Waiting != 0 || offered.EachUSD != 2*most || offered.MostUSD != float64(config.Default().Limits.AgentRuns)*most {
				t.Errorf("the lead sees %+v", offered)
			}
			step := result.Plan.Steps[slices.IndexFunc(result.Plan.Steps, func(s plan.Step) bool { return s.Kind == plan.Repairs })]
			if got := fmt.Sprintf("%s, %s", step.By, step.State); got != tt.state || step.CostUSD != tt.cost || step.Result != tt.result || step.Why != tt.why {
				t.Errorf("step = %+v", step)
			}
			repairs := result.Repositories[0].CodeRepairs
			if len(repairs) != 1 || !strings.Contains(repairs[0].Skipped, tt.skipped) || (repairs[0].Patch != "") != (tt.ready == 1) || asked != tt.asked {
				t.Errorf("the agent ran %d times, repairs = %+v", asked, repairs)
			}
		})
	}
}

// The work is no use without its second step, so it needs money for both.
func TestARepairNeedsMoneyForBothSteps(t *testing.T) {
	t.Parallel()
	step := config.Default().Agent.MaxBudgetUSD
	for name, tt := range map[string]struct {
		allowance spend.Allowance
		turns     []turn
	}{
		"enough":            {spend.Allowance{USD: 2 * step, Usual: 2 * step}, []turn{{"tests/new.sh": showsIt}, {"shop.js": safe}}},
		"for one step":      {spend.Allowance{USD: 1.5 * step, Usual: 1.5 * step}, nil},
		"kept for critical": {spend.Allowance{USD: 9 * step}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			memory := LoadMemory("")
			got, _, _ := repairingFor(t, spend.NewPurse(tt.allowance), nil, memory, nil, tt.turns...)
			if made := got.Patch != ""; made != (len(tt.turns) > 0) || !made && (got.Skipped != noMoney || len(memory.state.Failed) > 0) {
				t.Errorf("repair = %+v, memory = %+v", got, memory.state)
			}
		})
	}
}

func TestTheSummaryListsTheRepairs(t *testing.T) {
	t.Parallel()
	got := codeList(bundle.Repository{Name: "acme/web", Commit: "c1", CodeRepairs: []bundle.CodeRepair{
		{Rule: "javascript-sql-injection", File: "shop.js", Lines: []int{2}, Patch: "x.patch", Agent: &bundle.Agent{Attempts: 2, CostUSD: 0.5}},
		{Rule: "javascript-sql-injection", File: "pay.js", Lines: []int{7, 9}, Skipped: "no test shows the mistake: <b>."},
	}})
	want := "Repairs of real mistakes in the code:\n\n" +
		"- `javascript-sql-injection` in [shop.js:2](https://github.com/acme/web/blob/c1/shop.js#L2): ready. A new test fails without it, all tests pass with it, and Opengrep no longer finds the mistake (the agent ran 2 times for $0.50)\n" +
		"- `javascript-sql-injection` in [pay.js:7](https://github.com/acme/web/blob/c1/pay.js#L7): no test shows the mistake: &lt;b&gt;\n"
	if got != want {
		t.Errorf("got:\n%s", got)
	}
}
