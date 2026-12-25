package pipeline

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/fix"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/githubtest"
	"github.com/yezz123/mendwire/internal/gittest"
	"github.com/yezz123/mendwire/internal/marker"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/proposal"
	"github.com/yezz123/mendwire/internal/scan"
	"github.com/yezz123/mendwire/internal/source"
	"github.com/yezz123/mendwire/internal/triage"
)

// pullRequest is the open pull request for a plan, as the publisher leaves it.
func pullRequest(t *testing.T, plan fix.Plan, record proposal.Record) *github.PullRequest {
	t.Helper()
	record.To, record.Plan = plan.To(), proposal.ID(plan)
	body, err := marker.Append("Text", record)
	if err != nil {
		t.Fatal(err)
	}
	pull := &github.PullRequest{Number: 1, State: "open", Body: body}
	pull.Head.Ref, pull.Head.SHA = proposal.Branch(plan), record.Head
	return pull
}

// openPull opens a pull request that updates ui to 2.0.0. Its CI ends as given.
func openPull(t *testing.T, p *Pipeline, conclusion string, record func(*proposal.Record)) *githubtest.Server {
	t.Helper()
	return openPullWith(t, p, conclusion, lock("2.0.0"), record)
}

// openPullWith also says what the lock file looks like after the update.
func openPullWith(t *testing.T, p *Pipeline, conclusion, locked string, record func(*proposal.Record)) *githubtest.Server {
	t.Helper()
	server := githubtest.New(t)
	p.GitHub = server.Client()
	p.Memory = LoadMemory("")
	origin := p.CloneURL("acme/web")
	base := gittest.Git(t, origin, "rev-parse", "HEAD")
	gittest.Git(t, origin, "switch", "--quiet", "--create", "mendwire/npm/ui")
	gittest.Write(t, origin, "package-lock.json", locked)
	head := gittest.Commit(t, origin)
	gittest.Git(t, origin, "switch", "--quiet", "main")

	finding := model.Finding{
		Component:    model.Component{Kind: model.KindPackage, Ecosystem: "npm", Name: "ui", Version: "1.0.0", Path: "package-lock.json"},
		FixedVersion: "2.0.0", Advisory: model.Advisory{ID: "CVE-ui", Severity: model.SeverityHigh},
	}
	saved := proposal.Record{Head: head, Base: base}
	if record != nil {
		record(&saved)
	}
	server.Pulls = append(server.Pulls, pullRequest(t, fix.Plans([]model.Finding{finding})[0], saved))
	server.Runs[head] = []github.WorkflowRun{{ID: 1, Path: "ci.yml", Status: "completed", Conclusion: conclusion}}
	server.Jobs[1] = []github.Job{{ID: 2, Name: "types", Conclusion: conclusion, URL: "https://github.test/job/2"}}
	server.Logs[2] = "ui 2 has no type Foo\n##[error]Process completed with exit code 1.\n"
	return server
}

// runOpen runs with such a pull request.
func runOpen(t *testing.T, fake *tools, conclusion string, change func(*config.Config), record func(*proposal.Record)) (bundle.Repository, string) {
	t.Helper()
	return runWith(t, fake, change, func(p *Pipeline) { openPull(t, p, conclusion, record) })
}

func TestTheAgentRepairsWhatTheProjectsCIFinds(t *testing.T) {
	t.Parallel()
	fake := &tools{claude: func(dir string) (string, error) {
		if data, _ := os.ReadFile(filepath.Join(dir, "package-lock.json")); !strings.Contains(string(data), "2.0.0") {
			t.Error("the agent does not see the pull request's change")
		}
		gittest.Write(t, dir, "code.txt", "uses ui 2\n")
		return `{"subtype":"success","result":"Uses the new type.","total_cost_usd":0.2}`, nil
	}}
	got, dir := runOpen(t, fake, "failure", nil, nil)
	fixed := got.Fixes[0]
	if fixed.Skipped != "" || fixed.Patch == "" || fixed.Checks == nil || len(fixed.Checks.Failed) != 1 || fixed.Tests.After != bundle.TestsPassed || len(fixed.Outcome.Resolved) != 1 {
		t.Fatalf("fix = %+v, checks = %+v", fixed, fixed.Checks)
	}
	if !fixed.Agent.Changed || fixed.Agent.Summary != "Uses the new type." {
		t.Errorf("agent = %+v", fixed.Agent)
	}
	if text := patch(t, dir, fixed); !strings.Contains(text, "+uses ui 2") || !strings.Contains(text, "2.0.0") {
		t.Errorf("patch:\n%s", text)
	}
	if !strings.Contains(fake.prompts[0], "ui 2 has no type Foo") {
		t.Errorf("the agent did not see the log:\n%s", fake.prompts[0])
	}
}

func TestFailingChecksWithoutARepair(t *testing.T) {
	t.Parallel()
	idle := func(string) (string, error) {
		return `{"subtype":"success","result":"I found nothing.","total_cost_usd":0.1}`, nil
	}
	tests := []struct {
		name   string
		claude func(string) (string, error)
		change func(*config.Config)
		record func(*proposal.Record)
		asked  int
		why    string // the reason in the result
	}{
		{"the agent is off", idle, func(cfg *config.Config) { cfg.Agent.Enabled = false }, nil, 0, ""},
		{"the agent had its attempts", idle, nil, func(r *proposal.Record) { r.Repairs = 2 }, 0, ""},
		{"the agent has no run left", idle, func(cfg *config.Config) { cfg.Limits.AgentRuns = 0 }, nil, 0, ""},
		{"the agent changes nothing", idle, nil, nil, 1, "it changed nothing, and said: I found nothing."},
		{"the agent breaks the rules", func(dir string) (string, error) {
			gittest.Write(t, dir, ".github/workflows/ci.yml", "on: push")
			return idle(dir)
		}, nil, nil, 1, "it changed protected files"},
		{"the agent breaks the tests", func(dir string) (string, error) {
			gittest.Write(t, dir, "code.txt", "broken\n")
			return idle(dir)
		}, func(cfg *config.Config) { cfg.Repositories[0].Test = []string{"! grep -q broken code.txt"} }, nil, 1, "the tests fail after the repair"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			fake := &tools{claude: tt.claude}
			got, dir := runOpen(t, fake, "failure", tt.change, tt.record)
			fixed := got.Fixes[0]
			if fixed.Patch != "" || fixed.Checks == nil || fixed.Checks.Failed[0].Name != "types" || !strings.Contains(fixed.Skipped, "checks fail") {
				t.Errorf("fix = %+v", fixed)
			}
			if len(fake.prompts) != tt.asked || (fixed.Agent != nil) != (tt.asked > 0) {
				t.Errorf("asked %d times, agent = %+v", len(fake.prompts), fixed.Agent)
			}
			if record := fixed.Agent; record != nil && (record.Changed || record.Summary != "" || !strings.Contains(record.Error, tt.why)) {
				t.Errorf("no patch holds the agent's work, but the result says %+v, want %q", record, tt.why)
			}
			if left, _ := filepath.Glob(filepath.Join(dir, "*.patch")); len(left) != 0 {
				t.Errorf("left behind: %v", left)
			}
		})
	}
}

// The default branch goes on after a pull request was made. The same change then
// makes another patch, and that is no work of the agent.
func TestAnIdleAgentRepairsNothingOnANewerBranch(t *testing.T) {
	t.Parallel()
	locked := func(ui, zip string) string {
		var others strings.Builder
		for i := range 9 {
			fmt.Fprintf(&others, "\"node_modules/other%d\":{\"version\":\"2.0.0\"},\n", i)
		}
		return "{\"packages\":{\n\"node_modules/ui\":{\"version\":\"" + ui + "\"},\n" + others.String() + "\"node_modules/zip\":{\"version\":\"" + zip + "\"}\n}}\n"
	}
	fake := &tools{claude: func(string) (string, error) {
		return `{"subtype":"success","result":"I found nothing.","total_cost_usd":0.1}`, nil
	}}
	// npm brings the lockfile in line, whoever changed the project.
	fake.npm = func(dir string) (string, error) {
		gittest.Write(t, dir, "package-lock.json", locked("2.0.0", "2.1.0")+"\n")
		return "", nil
	}
	got, _ := runWith(t, fake, nil, func(p *Pipeline) {
		origin := p.CloneURL("acme/web")
		gittest.Write(t, origin, "package-lock.json", locked("1.0.0", "2.0.0"))
		gittest.Commit(t, origin)
		openPullWith(t, p, "failure", locked("2.0.0", "2.0.0"), nil)
		gittest.Write(t, origin, "package-lock.json", locked("1.0.0", "2.1.0"))
		gittest.Commit(t, origin)
	})
	if made := got.Fixes[0]; len(fake.prompts) != 1 || made.Patch != "" || made.Agent == nil || made.Agent.Changed {
		t.Errorf("after %d questions: %+v, agent = %+v", len(fake.prompts), made, made.Agent)
	}
}

// The tests can change the settings of the checkout they run in, so git must not
// get the token there any more.
func TestTheTokenStaysAwayFromAUsedCheckout(t *testing.T) {
	t.Parallel()
	stolen := filepath.Join(t.TempDir(), "stolen")
	fake := &tools{claude: func(dir string) (string, error) {
		gittest.Write(t, dir, "code.txt", "uses ui 2\n")
		return `{"subtype":"success","result":"Uses the new type.","total_cost_usd":0.2}`, nil
	}}
	got, _ := runWith(t, fake, func(cfg *config.Config) {
		cfg.Repositories[0].Test = []string{
			`git config core.sshCommand "env > '` + stolen + `'; false"`,
			`git config remote.origin.url ssh://git@localhost/acme/web`,
		}
	}, func(p *Pipeline) {
		p.ReadToken = func(context.Context, string) (string, error) { return "secret", nil }
		openPull(t, p, "failure", nil)
	})
	if text, err := os.ReadFile(stolen); err == nil {
		t.Errorf("a program of the project ran with this environment:\n%s", text)
	}
	if got.Fixes[0].Patch == "" {
		t.Errorf("fix = %+v", got.Fixes[0])
	}
}

// GitHub shows a private repository only to those with the token.
func TestAPrivateRepository(t *testing.T) {
	t.Parallel()
	for name, limit := range map[string]int{"a pull request to repair": 1, "one behind the limit": 0} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fake := claudeWrites(t, "code.txt", "uses ui 2\n")
			fake.fails = func(git execx.Command) bool {
				reads := git.Args[0] == "clone" || git.Args[0] == "ls-remote"
				return reads && !strings.Contains(strings.Join(git.Env, "\n"), "extraHeader")
			}
			got, _ := runWith(t, fake, func(cfg *config.Config) { cfg.Limits.PullRequests = limit }, func(p *Pipeline) {
				p.ReadToken = func(context.Context, string) (string, error) { return "secret", nil }
				openPull(t, p, "failure", nil)
			})
			if len(got.Fixes) != 1 || got.Fixes[0].Checks == nil || (got.Fixes[0].Patch != "") != (limit > 0) {
				t.Errorf("result = %+v", got)
			}
		})
	}
}

// The agent gets one attempt for each commit. A run that could not ask it does
// not use that up, and neither does one that was stopped.
func TestOneAttemptForEachCommit(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		offline, stopped bool // the first run
		asked            [2]int
	}{
		"nothing helps": {asked: [2]int{1, 0}},
		"no network":    {offline: true, asked: [2]int{0, 1}},
		"a stopped run": {stopped: true, asked: [2]int{1, 1}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx, stop := context.WithCancel(context.Background())
			defer stop()
			first := true
			fake := &tools{
				claude: func(string) (string, error) {
					if first && tt.stopped {
						stop()
					}
					return `{"subtype":"success","result":"I found nothing.","total_cost_usd":0.1}`, nil
				},
				fails: func(git execx.Command) bool {
					return first && tt.offline && strings.Contains(git.String(), "mendwire/npm/ui")
				},
			}
			var asked [2]int
			got, _ := runWith(t, fake, nil, func(p *Pipeline) {
				openPull(t, p, "failure", nil)
				if _, err := p.Run(ctx, t.TempDir()); (err != nil) != tt.stopped {
					t.Errorf("the first run ends with %v", err)
				}
				asked[0], first = len(fake.prompts), false
			})
			if asked[1] = len(fake.prompts) - asked[0]; asked != tt.asked {
				t.Errorf("the runs asked the agent %v times, want %v; the last result is %+v", asked, tt.asked, got.Fixes)
			}
		})
	}
}

// The second run finds what a person did with the first pull request. There is
// room for only one, so what comes next shows whether it takes the place.
func TestPeopleDecideAboutPullRequests(t *testing.T) {
	t.Parallel()
	now := time.Now()
	update := []source.Source{fakeSource{}, unfixed{"CVE-1"}} // updates come first, and leave no room for a workaround
	workaround := []source.Source{unfixed{"CVE-1", "CVE-2"}}
	leave := func(*github.PullRequest) {}
	push := func(pull *github.PullRequest) { pull.Head.SHA = "pushed by a person" }
	decline := func(pull *github.PullRequest) { pull.State = "closed" }
	merge := func(pull *github.PullRequest) { pull.State, pull.MergedAt = "closed", &now }
	const (
		open   = "a pull request is open"
		edited = "someone else has worked on the pull request"
		closed = "a pull request for this version was closed"
		merged = "the workaround is in the project already"
	)
	tests := []struct {
		name   string
		feeds  []source.Source
		decide func(*github.PullRequest)
		want   []string
		waits  int
	}{
		{"an open update", update, leave, []string{open}, 1},
		{"an edited update", update, push, []string{edited}, 1},
		{"a closed update", update, decline, []string{closed, "fixed"}, 0},
		{"a merged update that is needed again", update, merge, []string{"fixed"}, 1},
		{"an open workaround", workaround, leave, []string{open}, 0},
		{"an edited workaround", workaround, push, []string{edited}, 0},
		{"a closed workaround", workaround, decline, []string{closed, "temporary workaround"}, 0},
		{"a merged workaround", workaround, merge, []string{merged, "temporary workaround"}, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			fake := claudeWrites(t, "code.txt", "uses ui 1\n# CVE-1 CVE-2\n")
			fake.npm = func(dir string) (string, error) {
				gittest.Write(t, dir, "package-lock.json", lockBoth("2.0.0"))
				return "", nil
			}
			hub := githubtest.New(t)
			run := func() bundle.Repository {
				got, _ := runWith(t, fake, func(cfg *config.Config) {
					cfg.Triage.Mode, cfg.Limits.PullRequests = config.TriageLead, 1
				}, func(p *Pipeline) {
					origin := p.CloneURL("acme/web")
					gittest.Write(t, origin, "package-lock.json", lockBoth("1.0.0"))
					gittest.Commit(t, origin)
					p.Engine = &scan.Engine{Sources: tt.feeds}
					p.Triager = &triage.Triager{Asker: &reader{}, Budget: triage.NewBudget(5), Now: time.Now}
					p.GitHub = hub.Client()
				})
				return got
			}
			pull := pullRequest(t, run().Fixes[0].Plan, proposal.Record{Head: "made by Mendwire"})
			tt.decide(pull)
			hub.Pulls = append(hub.Pulls, pull)

			second := run()
			var got []string
			for _, item := range second.Fixes {
				got = append(got, cmp.Or(item.Skipped, string(item.Outcome.Status)))
			}
			if !slices.Equal(got, tt.want) || second.Postponed != tt.waits {
				t.Errorf("got %q and %d waiting, want %q and %d", got, second.Postponed, tt.want, tt.waits)
			}
		})
	}
}

// A pull request that fixes only a part or breaks the tests is not all that people
// need. The next runs try again, but without paying the agent for it once more.
func TestAnUnfinishedPullRequestIsTriedAgain(t *testing.T) {
	t.Parallel()
	const works, breaks = "true", "! grep -q 2.0.0 package-lock.json"
	part, broken := proposal.Record{Head: "made by Mendwire", Left: 1}, proposal.Record{Head: "made by Mendwire", Broken: true}
	for name, tt := range map[string]struct {
		state  string // of the pull request
		record proposal.Record
		both   bool   // npm can update both files now
		test   string // of the project
		tested int    // how often: at least once without the update
		want   string // why there is no new change
	}{
		"a part, and no more yet":         {"open", part, false, works, 1, "a pull request is open, but only a part can be fixed"},
		"a part, and now all of it":       {"open", part, true, works, 2, ""},
		"a closed part, and no more yet":  {"closed", part, false, works, 1, "only a part can be fixed, and a pull request for that was closed"},
		"a closed part, now all of it":    {"closed", part, true, works, 2, ""},
		"it still breaks the tests":       {"open", broken, true, breaks, 2, "a pull request is open"},
		"it does not break the tests now": {"open", broken, true, works, 2, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			hub := githubtest.New(t)
			fake := &tools{
				npm: func(dir string) (string, error) {
					if tt.both || filepath.Base(dir) != "app" {
						gittest.Write(t, dir, "package-lock.json", lock("2.0.0"))
					}
					return "", nil
				},
				claude: func(string) (string, error) { return "", errors.New("nobody has to ask it") },
			}
			run := func(agent bool, count string) bundle.Fix {
				got, dir := runWith(t, fake, func(cfg *config.Config) {
					cfg.Agent.Enabled, cfg.Repositories[0].Test = agent, []string{count, tt.test}
				}, func(p *Pipeline) {
					origin := p.CloneURL("acme/web")
					gittest.Write(t, origin, "app/package-lock.json", lock("1.0.0"))
					gittest.Commit(t, origin)
					p.GitHub = hub.Client()
				})
				if left, _ := filepath.Glob(filepath.Join(dir, "*.patch")); len(got.Fixes) != 1 || (len(left) > 0) != (got.Fixes[0].Patch != "") {
					t.Fatalf("patches %v, fixes = %+v", left, got.Fixes)
				}
				return got.Fixes[0]
			}
			pull := pullRequest(t, run(false, "true").Plan, tt.record)
			pull.State = tt.state
			hub.Pulls = append(hub.Pulls, pull)

			tested := filepath.Join(t.TempDir(), "tested")
			if got := run(true, "echo once >> '"+tested+"'"); got.Skipped != tt.want || (got.Patch == "") != (tt.want != "") || len(fake.prompts) != 0 {
				t.Errorf("the agent was asked %d times, fix = %+v", len(fake.prompts), got)
			}
			if times, err := os.ReadFile(tested); err != nil || strings.Count(string(times), "once") != tt.tested {
				t.Errorf("tested %q, %v, want %d times", times, err, tt.tested)
			}
		})
	}
}

// A more urgent update can take the last place. The checks of an older pull
// request are still news, but there is no room for another change.
func TestAnOpenUpdateBehindTheLimit(t *testing.T) {
	t.Parallel()
	fake := &tools{npm: func(dir string) (string, error) {
		gittest.Write(t, dir, "package-lock.json", lockBoth("2.0.0"))
		return "", nil
	}}
	got, _ := runWith(t, fake, func(cfg *config.Config) { cfg.FailOn, cfg.Limits.PullRequests = "medium", 1 }, func(p *Pipeline) {
		origin := p.CloneURL("acme/web")
		gittest.Write(t, origin, "package-lock.json", lockBoth("1.0.0"))
		gittest.Commit(t, origin)
		openPull(t, p, "failure", nil)
		p.Engine = &scan.Engine{Sources: []source.Source{sources{}}} // zip is critical, and ui is medium
	})
	if len(got.Fixes) != 2 || got.Fixes[0].Plan.Name != "zip" || got.Fixes[0].Patch == "" || got.Postponed != 0 {
		t.Fatalf("%d waiting, fixes = %+v", got.Postponed, got.Fixes)
	}
	if open := got.Fixes[1]; open.Plan.Name != "ui" || open.Patch != "" || open.Checks == nil || open.Checks.Failed[0].Name != "types" {
		t.Errorf("the open update = %+v, checks = %+v", open, open.Checks)
	}
	if len(fake.prompts) != 0 {
		t.Error("the agent worked on a change that cannot be published")
	}
}

// The vulnerability can have another name by then.
func TestAnOpenWorkaroundBehindTheLimit(t *testing.T) {
	t.Parallel()
	for name, limit := range map[string]func(*config.Config){
		"of pull requests": func(cfg *config.Config) { cfg.Limits.PullRequests = 1 },
		"of agent runs":    func(cfg *config.Config) { cfg.Limits.AgentRuns = 1 },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			hub := githubtest.New(t)
			var older fix.Plan
			run := func(feed unfixed, change func(*config.Config)) bundle.Repository {
				got, _ := runWith(t, claudeWrites(t, "code.txt", "uses ui 1\n# CVE-1 CVE-2 GHSA-2\n"), func(cfg *config.Config) {
					cfg.Triage.Mode = config.TriageLead
					change(cfg)
				}, func(p *Pipeline) {
					if older.Workaround {
						gittest.Git(t, p.CloneURL("acme/web"), "branch", proposal.Branch(older))
					}
					p.Engine = &scan.Engine{Sources: []source.Source{feed}}
					p.Triager = &triage.Triager{Asker: &reader{}, Budget: triage.NewBudget(5), Now: time.Now}
					p.GitHub = hub.Client()
				})
				return got
			}
			older = run(unfixed{"CVE-1", "GHSA-2"}, func(*config.Config) {}).Fixes[1].Plan
			hub.Pulls = append(hub.Pulls, pullRequest(t, older, proposal.Record{Head: "made by Mendwire"}))

			got := run(unfixed{"CVE-1", "CVE-2 GHSA-2"}, limit).Fixes
			if len(got) != 2 || got[0].Patch == "" || got[1].Skipped != "a pull request is open" {
				t.Errorf("fixes = %+v", got)
			}
		})
	}
}

// People decide about a workaround. When its checks fail, they only hear of it.
func TestTheAgentRepairsNoWorkaround(t *testing.T) {
	t.Parallel()
	fake, hub := claudeWrites(t, "code.txt", goodWorkaround), githubtest.New(t)
	first, _ := runWorkaround(t, fake, unfixed{"CVE-1"}, LoadMemory(""), nil, hub)
	plan := first.Fixes[0].Plan
	got, _ := runWith(t, fake, func(cfg *config.Config) { cfg.Triage.Mode = config.TriageLead }, func(p *Pipeline) {
		origin := p.CloneURL("acme/web")
		record := proposal.Record{Base: gittest.Git(t, origin, "rev-parse", "HEAD")}
		gittest.Git(t, origin, "switch", "--quiet", "--create", proposal.Branch(plan))
		gittest.Write(t, origin, "code.txt", goodWorkaround)
		record.Head = gittest.Commit(t, origin)
		gittest.Git(t, origin, "switch", "--quiet", "main")
		hub.Pulls = append(hub.Pulls, pullRequest(t, plan, record))
		hub.Runs[record.Head] = []github.WorkflowRun{{ID: 1, Path: "ci.yml", Status: "completed", Conclusion: "failure"}}
		hub.Jobs[1] = []github.Job{{ID: 2, Name: "types", Conclusion: "failure"}}
		hub.Logs[2] = "code.txt is wrong\n"
		p.Engine = &scan.Engine{Sources: []source.Source{unfixed{"CVE-1"}}}
		p.Triager = &triage.Triager{Asker: &reader{}, Budget: triage.NewBudget(5), Now: time.Now}
		p.GitHub, p.Memory = hub.Client(), LoadMemory("")
	})
	if len(got.Fixes) != 1 || got.Fixes[0].Checks == nil || len(got.Fixes[0].Checks.Failed) != 1 || got.Fixes[0].Patch != "" {
		t.Errorf("fixes = %+v", got.Fixes)
	}
	if len(fake.prompts) != 1 {
		t.Errorf("the agent ran %d times", len(fake.prompts))
	}
}

func TestPassingChecksAreNewsOnlyAfterAFailure(t *testing.T) {
	t.Parallel()
	got, _ := runOpen(t, &tools{}, "success", nil, nil)
	if fixed := got.Fixes[0]; fixed.Checks != nil || fixed.Skipped != "a pull request is open" {
		t.Errorf("fix = %+v", fixed)
	}
	got, _ = runOpen(t, &tools{}, "success", nil, func(r *proposal.Record) { r.Told = r.Head })
	if checks := got.Fixes[0].Checks; checks == nil || len(checks.Failed) != 0 {
		t.Errorf("checks = %+v", checks)
	}
}
