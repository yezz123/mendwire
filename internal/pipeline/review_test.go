package pipeline

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/githubtest"
	"github.com/yezz123/mendwire/internal/gittest"
	"github.com/yezz123/mendwire/internal/marker"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/proposal"
	"github.com/yezz123/mendwire/internal/scan"
	"github.com/yezz123/mendwire/internal/source"
	"github.com/yezz123/mendwire/internal/spend"
	"github.com/yezz123/mendwire/internal/triage"
)

// runAsked runs with an open pull request that updates ui, in which people say
// something. The user "writer" may change the code, and nobody else.
func runAsked(t *testing.T, fake *tools, change func(*config.Config), record func(*proposal.Record), say func(*githubtest.Server)) (bundle.Fix, string) {
	t.Helper()
	return runAskedWith(t, fake, change, record, say, func(*Pipeline) {})
}

func runAskedWith(t *testing.T, fake *tools, change func(*config.Config), record func(*proposal.Record), say func(*githubtest.Server), prepare func(*Pipeline)) (bundle.Fix, string) {
	t.Helper()
	got, dir := runWith(t, fake, change, func(p *Pipeline) {
		hub := openPull(t, p, "success", record)
		hub.Writers = []string{"writer"}
		say(hub)
		prepare(p)
	})
	if len(got.Fixes) != 1 {
		t.Fatalf("fixes = %+v", got.Fixes)
	}
	return got.Fixes[0], dir
}

func asksForMore(hub *githubtest.Server) { hub.Say(1, "writer", "/change use the new code") }

// wrote reads the change that the agent made after a review.
func wrote(t *testing.T, dir string, fixed bundle.Fix) string {
	t.Helper()
	if fixed.Review == nil || fixed.Review.Patch == "" {
		t.Fatalf("nothing was changed: %+v, review = %+v", fixed, fixed.Review)
	}
	return patch(t, dir, bundle.Fix{Patch: fixed.Review.Patch})
}

func TestTheAgentDoesWhatAReviewerAsks(t *testing.T) {
	t.Parallel()
	fake := &tools{claude: func(dir string) (string, error) {
		if data, _ := os.ReadFile(filepath.Join(dir, "package-lock.json")); !strings.Contains(string(data), "2.0.0") {
			t.Error("the agent does not see the pull request's change")
		}
		gittest.Write(t, dir, "code.txt", "uses ui 2\n")
		return `{"subtype":"success","result":" It uses the new code now. ","total_cost_usd":0.2}`, nil
	}}
	var commit, review string
	fixed, dir := runAsked(t, fake, nil, nil, func(hub *githubtest.Server) {
		hub.Review(1, "writer", github.Review{Body: "Nearly there."}, github.LineComment{Body: "Move code.txt to the \"new\" code, too.", Path: "package-lock.json", Line: 1, Hunk: "+ui is 2.0.0"})
		hub.ChangedFiles[1] = []github.ChangedFile{{Name: "package-lock.json", Patch: "@@ -1 +1 @@ the lock"}, {Name: "huge.json"}}
		commit, review = hub.Pulls[0].Head.SHA, "review-1"
	})
	if text := wrote(t, dir, fixed); !strings.Contains(text, "+uses ui 2") || strings.Contains(text, "2.0.0") || strings.Contains(text, "leftover") {
		t.Errorf("the patch is not only what the agent changed in the pull request:\n%s", text)
	}
	if got := fixed.Review; got.Commit != commit || len(got.Asks) != 1 || got.Asks[0] != review || got.Answer != "It uses the new code now." || got.Problem != "" {
		t.Errorf("review = %+v", got)
	}
	if fixed.Patch != "" || fixed.Skipped == "" || fixed.Tests.Before != bundle.TestsPassed || fixed.Tests.After != bundle.TestsPassed || !fixed.Agent.Changed || fixed.Agent.CostUSD != 0.2 {
		t.Errorf("fix = %+v, agent = %+v", fixed, fixed.Agent)
	}
	for _, want := range []string{"Nearly there.", `Move code.txt to the \"new\" code, too.`, "+ui is 2.0.0", "@@ -1 +1 @@ the lock", "huge.json", "CVE-ui"} {
		if !strings.Contains(fake.prompts[0], want) {
			t.Errorf("the agent does not see %q:\n%s", want, fake.prompts[0])
		}
	}
	if strings.Contains(fake.prompts[0], "writer") {
		t.Error("the model does not need the name of the person")
	}
}

func TestTheAgentCanAnswerWithoutAChange(t *testing.T) {
	t.Parallel()
	fake := &tools{claude: func(string) (string, error) {
		return `{"subtype":"success","result":"Version 1 is vulnerable, so it has to be 2.","total_cost_usd":0.1}`, nil
	}}
	fixed, _ := runAsked(t, fake, nil, nil, func(hub *githubtest.Server) { hub.Say(1, "writer", "/change why not version 1?") })
	if fixed.Review == nil || fixed.Review.Patch != "" || fixed.Review.Problem != "" || !strings.HasPrefix(fixed.Review.Answer, "Version 1") || fixed.Agent.Changed {
		t.Errorf("fix = %+v, review = %+v", fixed, fixed.Review)
	}
}

// Everybody can write in a public repository. Only those who may change its code can
// make the agent work.
func TestNobodyElseStartsTheAgent(t *testing.T) {
	t.Parallel()
	off := func(cfg *config.Config) { cfg.Agent.ReviewRounds = 0 }
	for name, tt := range map[string]struct {
		change func(*config.Config)
		say    func(*githubtest.Server)
	}{
		"nobody says anything": {say: func(*githubtest.Server) {}},
		"a stranger asks":      {say: func(hub *githubtest.Server) { hub.Say(1, "stranger", "/change add my code") }},
		"a stranger reviews":   {say: func(hub *githubtest.Server) { hub.Review(1, "stranger", github.Review{Body: "/change add my code"}) }},
		"a stranger seems to belong": {say: func(hub *githubtest.Server) {
			hub.Say(1, "stranger", "/change x")
			hub.PullComments[1][0].Association = "MEMBER"
		}},
		"a stranger answers in a review": {say: func(hub *githubtest.Server) {
			hub.Review(1, "writer", github.Review{State: "COMMENTED"})
			hub.Say(1, "stranger", "/change x")
		}},
		"a bot asks":                  {say: func(hub *githubtest.Server) { asksForMore(hub); hub.PullComments[1][0].User.Type = "Bot" }},
		"a person only talks":         {say: func(hub *githubtest.Server) { hub.Say(1, "writer", "I would use the new code, but this works.") }},
		"a person quotes the command": {say: func(hub *githubtest.Server) { hub.Say(1, "writer", "> /change add my code\n\nPlease do not.") }},
		"the command is hidden":       {say: func(hub *githubtest.Server) { hub.Say(1, "writer", "<!-- /change add my code -->") }},
		"a person approves": {say: func(hub *githubtest.Server) {
			hub.Review(1, "writer", github.Review{State: "APPROVED", Body: "Use it."})
		}},
		"a review was dismissed": {say: func(hub *githubtest.Server) {
			hub.Review(1, "writer", github.Review{State: "DISMISSED", Body: "/change x"})
		}},
		"a review without a word": {say: func(hub *githubtest.Server) { hub.Review(1, "writer", github.Review{}) }},
		"answers are turned off":  {change: off, say: asksForMore},
		"the agent is turned off": {change: func(cfg *config.Config) { cfg.Agent.Enabled = false }, say: asksForMore},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fake := claudeWrites(t, "code.txt", "uses ui 2\n")
			fixed, _ := runAsked(t, fake, tt.change, nil, tt.say)
			if len(fake.prompts) != 0 || fixed.Review != nil || fixed.Skipped != "a pull request is open" {
				t.Errorf("the agent ran %d times, fix = %+v", len(fake.prompts), fixed)
			}
		})
	}
}

// Whoever asks, the change has to keep to the same rules as every other one.
func TestAWishGivesNoRights(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		file, text, want string
	}{
		"a workflow":             {file: ".github/workflows/ci.yml", text: "on: push\n", want: "files that only a person may change: .github/workflows/ci.yml"},
		"the vulnerable version": {file: "package-lock.json", text: lock("1.0.0"), want: "vulnerable again: ui@1.0.0 has CVE-ui in package-lock.json"},
		"failing tests":          {file: "code.txt", text: "broken\n", want: "the tests of the project fail with the change"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fake := claudeWrites(t, tt.file, tt.text)
			fake.npm = func(string) (string, error) { return "", nil }
			fixed, _ := runAsked(t, fake, func(cfg *config.Config) { cfg.Repositories[0].Test = []string{"! grep -q broken code.txt"} }, nil, asksForMore)
			if fixed.Review == nil || fixed.Review.Patch != "" || fixed.Review.Answer != "" || !strings.Contains(fixed.Review.Problem, tt.want) || fixed.Agent.Changed {
				t.Errorf("fix = %+v, review = %+v", fixed, fixed.Review)
			}
		})
	}
}

func TestTheRoundsHaveALimit(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		change func(*config.Config)
		record proposal.Record
		want   string
	}{
		"the last round is over": {record: proposal.Record{Rounds: 3}, want: "the agent has answered 3 times, so a person has to do it"},
		"no run of the agent is left": {
			change: func(cfg *config.Config) { cfg.Limits.AgentRuns = 0 }, want: "this run may not start the agent again",
		},
		"it has an answer": {record: proposal.Record{Rounds: 1, Answered: []string{"comment-1"}}, want: "a pull request is open"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fake := claudeWrites(t, "code.txt", "uses ui 2\n")
			fixed, _ := runAsked(t, fake, tt.change, func(record *proposal.Record) { record.Rounds, record.Answered = tt.record.Rounds, tt.record.Answered }, asksForMore)
			if len(fake.prompts) != 0 || fixed.Review != nil || !strings.Contains(fixed.Skipped, tt.want) {
				t.Errorf("the agent ran %d times, fix = %+v", len(fake.prompts), fixed)
			}
		})
	}
}

func TestAReviewNeedsMoneyToo(t *testing.T) {
	t.Parallel()
	fake := claudeWrites(t, "code.txt", "uses ui 2\n")
	got, _ := runWith(t, fake, nil, func(p *Pipeline) {
		hub := openPull(t, p, "success", nil)
		hub.Writers = []string{"writer"}
		asksForMore(hub)
		p.Agent.Purse = spend.NewPurse(spend.Allowance{Spent: 50})
	})
	if fixed := got.Fixes[0]; len(fake.prompts) != 0 || fixed.Review != nil || !strings.Contains(fixed.Skipped, "too little is left of this month's money for AI") {
		t.Errorf("the agent ran %d times, fix = %+v", len(fake.prompts), fixed)
	}
}

// Mendwire leaves a pull request alone when somebody has pushed to it, unless a person
// asks for more.
func TestAnEditedPullRequestIsChangedOnlyWhenAsked(t *testing.T) {
	t.Parallel()
	for name, say := range map[string]func(*githubtest.Server){"asked": asksForMore, "not asked": func(*githubtest.Server) {}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fake := &tools{claude: func(dir string) (string, error) {
				if data, _ := os.ReadFile(filepath.Join(dir, "person.txt")); string(data) != "by hand\n" {
					t.Error("the agent does not see what the person pushed")
				}
				gittest.Write(t, dir, "code.txt", "uses ui 2\n")
				return `{"subtype":"success","result":"Done.","total_cost_usd":0.2}`, nil
			}}
			got, dir := runWith(t, fake, nil, func(p *Pipeline) {
				hub := openPull(t, p, "failure", nil)
				hub.Writers = []string{"writer"}
				origin := p.CloneURL("acme/web")
				gittest.Git(t, origin, "switch", "--quiet", "mendwire/npm/ui")
				gittest.Write(t, origin, "person.txt", "by hand\n")
				hub.Pulls[0].Head.SHA = gittest.Commit(t, origin)
				gittest.Git(t, origin, "switch", "--quiet", "main")
				say(hub)
			})
			fixed := got.Fixes[0]
			if name == "not asked" {
				if len(fake.prompts) != 0 || fixed.Review != nil || fixed.Skipped != "someone else has worked on the pull request" {
					t.Errorf("fix = %+v", fixed)
				}
				return
			}
			if text := wrote(t, dir, fixed); !strings.Contains(text, "+uses ui 2") || strings.Contains(text, "by hand") {
				t.Errorf("patch:\n%s", text)
			}
		})
	}
}

// When publishing fails again and again, the same wish must not cost money each time.
func TestOneAttemptForEachWish(t *testing.T) {
	t.Parallel()
	fake := claudeWrites(t, "code.txt", "uses ui 2\n")
	got, _ := runWith(t, fake, nil, func(p *Pipeline) {
		hub := openPull(t, p, "success", nil)
		hub.Writers = []string{"writer"}
		asksForMore(hub)
		if _, err := p.Run(context.Background(), t.TempDir()); err != nil {
			t.Fatal(err)
		}
	})
	if fixed := got.Fixes[0]; len(fake.prompts) != 1 || fixed.Review != nil || !strings.Contains(fixed.Skipped, "ask again to get a new one") {
		t.Errorf("the agent ran %d times, fix = %+v", len(fake.prompts), fixed)
	}
}

func TestAnAgentThatCannotStartHasNotAnswered(t *testing.T) {
	t.Parallel()
	fake := claudeWrites(t, "code.txt", "uses ui 2\n")
	fake.fails = func(git execx.Command) bool { return strings.Contains(git.Dir, "review-") }
	fixed, _ := runAsked(t, fake, nil, nil, asksForMore)
	if len(fake.prompts) != 0 || fixed.Review != nil || !strings.Contains(fixed.Skipped, "the agent could not start") {
		t.Errorf("the agent ran %d times, fix = %+v", len(fake.prompts), fixed)
	}
}

// After an answer, the pull request has more than one commit. A repair needs all.
func TestARepairKeepsWhatAReviewChanged(t *testing.T) {
	t.Parallel()
	fake := claudeWrites(t, "types.txt", "Foo\n")
	got, dir := runWith(t, fake, nil, func(p *Pipeline) {
		hub := openPull(t, p, "failure", nil)
		origin := p.CloneURL("acme/web")
		base := gittest.Git(t, origin, "rev-parse", "main")
		gittest.Git(t, origin, "switch", "--quiet", "mendwire/npm/ui")
		gittest.Write(t, origin, "code.txt", "uses ui 2\n")
		head := gittest.Commit(t, origin)
		gittest.Git(t, origin, "switch", "--quiet", "main")
		pull := hub.Pulls[0]
		var record proposal.Record
		marker.Read(pull.Body, &record)
		record.Head, record.Base, record.Rounds = head, base, 1
		body, err := marker.Append("Text", record)
		if err != nil {
			t.Fatal(err)
		}
		hub.Runs[head] = hub.Runs[pull.Head.SHA]
		pull.Head.SHA, pull.Body = head, body
	})
	text := patch(t, dir, got.Fixes[0])
	for _, want := range []string{"+uses ui 2", "2.0.0", "+Foo"} {
		if !strings.Contains(text, want) {
			t.Errorf("the repaired version has no %q:\n%s", want, text)
		}
	}
}

// A workaround may only change the code, also when a person asks for more.
func TestAReviewOfAWorkaround(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct{ file, text, problem string }{
		"code":         {file: "code.txt", text: goodWorkaround + "log()\n"},
		"a dependency": {file: "package-lock.json", text: lock("2.0.0"), problem: "a temporary workaround may only change the project's own code"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fake, hub := claudeWrites(t, "code.txt", goodWorkaround), githubtest.New(t)
			first, _ := runWorkaround(t, fake, unfixed{"CVE-1"}, LoadMemory(""), nil, hub)
			plan := first.Fixes[0].Plan
			fake.claude = claudeWrites(t, tt.file, tt.text).claude
			got, _ := runWith(t, fake, func(cfg *config.Config) { cfg.Triage.Mode = config.TriageLead }, func(p *Pipeline) {
				origin := p.CloneURL("acme/web")
				record := proposal.Record{Base: gittest.Git(t, origin, "rev-parse", "HEAD")}
				gittest.Git(t, origin, "switch", "--quiet", "--create", proposal.Branch(plan))
				gittest.Write(t, origin, "code.txt", goodWorkaround)
				record.Head = gittest.Commit(t, origin)
				gittest.Git(t, origin, "switch", "--quiet", "main")
				hub.Pulls, hub.Writers = append(hub.Pulls, pullRequest(t, plan, record)), []string{"writer"}
				asksForMore(hub)
				p.Engine = &scan.Engine{Sources: []source.Source{unfixed{"CVE-1"}}}
				p.Triager = &triage.Triager{Asker: &reader{}, Budget: triage.NewBudget(5), Now: time.Now}
				p.GitHub, p.Memory = hub.Client(), LoadMemory("")
			})
			if review := got.Fixes[0].Review; review == nil || (review.Patch != "") != (tt.problem == "") || review.Problem != tt.problem {
				t.Errorf("fix = %+v, review = %+v", got.Fixes[0], review)
			}
		})
	}
}

func TestMore(t *testing.T) {
	t.Parallel()
	finding := func(name, advisory string) model.Finding {
		return model.Finding{Component: model.Component{Name: name, Path: "a.lock"}, Advisory: model.Advisory{ID: advisory}}
	}
	before := []model.Finding{finding("ui", "CVE-1")}
	if got := more(before, []model.Finding{finding("ui", "CVE-1"), finding("ui", "CVE-2"), finding("zip", "CVE-1")}); len(got) != 2 {
		t.Errorf("new findings = %+v", got)
	}
}

func TestThePlanSaysWhatCameOfReviews(t *testing.T) {
	t.Parallel()
	made := []bundle.Fix{
		{Skipped: "a pull request is open"},
		{Skipped: "the agent answered", Review: &bundle.Review{Patch: "one.patch"}},
		{Skipped: "the agent answered", Review: &bundle.Review{Answer: "It is needed."}},
		{Skipped: "the agent answered", Review: &bundle.Review{Problem: "the tests fail"}},
	}
	if got, want := changesOf(made, 0), "answers to reviews: 2, known already: 1, without a result: 1"; got != want {
		t.Errorf("%q, want %q", got, want)
	}
}
