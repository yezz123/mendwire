package pipeline

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/agent"
	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/githubtest"
	"github.com/yezz123/mendwire/internal/gittest"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/scan"
	"github.com/yezz123/mendwire/internal/source"
	"github.com/yezz123/mendwire/internal/triage"
)

// peopleKnow adds what people wrote down to a configuration.
func peopleKnow(cfg *config.Config) {
	yes := true
	cfg.Organization.Facts = "Every service is behind a login."
	cfg.Regions = []config.Region{{Name: "north", Facts: "The shop is open to all visitors.", Deployed: config.Deployments{Made: "2026-12-20", Services: []config.Service{
		{ID: "web-public", Repository: "acme/web", Environment: "production", Public: &yes},
	}}}}
	cfg.Repositories[0].Facts, cfg.Repositories[0].Regions = "Only staff can reach it.", []string{"north"}
}

func TestQuestionsHaveWhatPeopleKnow(t *testing.T) {
	t.Parallel()
	asker := &reader{exposure: triage.Exposures{{Region: "north", Exposure: triage.Reachable, Because: "web-public"}, {Region: "moon", Exposure: triage.Reachable, Because: "x"}}}
	check := func(name string, answers []triage.Answer) {
		t.Helper()
		if len(asker.saw) == 0 {
			t.Fatalf("%s: nobody was asked", name)
		}
		for _, question := range asker.saw {
			if question.Notes != "Only staff can reach it." || question.Organization != "Every service is behind a login." ||
				len(question.Regions) != 1 || question.Regions[0].Text != "The shop is open to all visitors." || len(question.Regions[0].Deployments) != 1 {
				t.Errorf("%s: the question is %+v", name, question)
			}
		}
		for _, answer := range answers {
			want := asker.exposure[:1]
			if answer.Verdict == triage.NotAffected {
				want = nil
			}
			if !reflect.DeepEqual(answer.Exposure, want) {
				t.Errorf("%s: %s has the exposure %+v, want %+v", name, answer.Package, answer.Exposure, want)
			}
		}
		asker.saw = nil
	}
	got := runTriageWith(t, asker, LoadMemory(""), func(cfg *config.Config) {
		peopleKnow(cfg)
		cfg.Mode, cfg.Triage.Mode = config.ModeReport, config.TriageWatch
	}, func(*Pipeline) {})
	check("a run", got.Triage.Answers)

	dir := project(t)
	gittest.Write(t, dir, "package-lock.json", lockBoth("1.0.0"))
	gittest.Commit(t, dir)
	cfg := config.Default()
	cfg.Repositories = []config.Repository{{Name: "acme/web"}}
	peopleKnow(&cfg)
	looks := &Pipeline{
		Config: cfg, Engine: &scan.Engine{Sources: []source.Source{sources{}}}, Runner: &tools{}, Log: slog.New(slog.DiscardHandler),
		CloneURL: func(string) string { return dir }, Triager: &triage.Triager{Asker: asker, Budget: triage.NewBudget(5), Now: time.Now},
	}
	found, err := looks.Look(t.Context(), cfg.Repositories, "Is ui a problem?", func(model.Finding) bool { return true })
	if err != nil || len(found) != 1 {
		t.Fatalf("%+v, %v", found, err)
	}
	check("an issue", found[0].Triage.Answers)
}

// Everybody can read a pull request of a public repository, and the agent could
// repeat there what it was told. So it is told nothing then.
func TestOnlyPrivateRepairsAndWorkaroundsHaveWhatPeopleKnow(t *testing.T) {
	t.Parallel()
	const path = "/repos/acme/web"
	for name, tt := range map[string]struct {
		change         func(cfg *config.Config)
		public, silent bool
		offline        bool
		told           bool
		asked          int
	}{
		"a private repository":                {change: peopleKnow, told: true, asked: 1},
		"a public one":                        {change: peopleKnow, public: true, asked: 1},
		"GitHub does not say what it is":      {change: peopleKnow, silent: true, asked: 1},
		"there is no GitHub to ask":           {change: peopleKnow, offline: true},
		"only the project has notes":          {change: func(cfg *config.Config) { cfg.Repositories[0].Facts = "Only staff can reach it." }, public: true, asked: 1},
		"nobody wrote anything for the agent": {change: func(cfg *config.Config) { peopleKnow(cfg); cfg.Organization.Facts, cfg.Repositories[0].Facts = "", "" }},
	} {
		asked := 0
		newHub := func() *githubtest.Server {
			asked = 0
			if tt.offline {
				return nil
			}
			hub := githubtest.New(t)
			hub.Private = !tt.public
			hub.Refuse = func(r *http.Request) bool {
				if r.URL.Path != path {
					return false
				}
				asked++
				return tt.silent
			}
			return hub
		}
		check := func(kind string, fake *tools, prompts int) {
			t.Helper()
			if len(fake.prompts) != prompts || asked != tt.asked {
				t.Errorf("%s, %s: the agent ran %d times, want %d, and GitHub was asked %d times, want %d", name, kind, len(fake.prompts), prompts, asked, tt.asked)
			}
			for _, prompt := range fake.prompts {
				for _, text := range []string{`"Notes": "Only staff can reach it."`, `"Organization": "Every service is behind a login."`} {
					if strings.Contains(prompt, text) != tt.told {
						t.Errorf("%s, %s: %s is there: %t, want %t", name, kind, text, !tt.told, tt.told)
					}
				}
				if strings.Contains(prompt, "The shop is open") || strings.Contains(prompt, "web-public") {
					t.Errorf("%s, %s: the agent got the regions:\n%s", name, kind, prompt)
				}
			}
		}

		repair := &tools{claude: func(dir string) (string, error) {
			gittest.Write(t, dir, "code.txt", "uses ui 2\n")
			return `{"subtype":"success","result":"Moved to the new API.","total_cost_usd":0.25}`, nil
		}}
		hub := newHub()
		runWith(t, repair, func(cfg *config.Config) {
			cfg.Repositories[0].Test = []string{needsNewCode}
			tt.change(cfg)
		}, func(p *Pipeline) {
			if hub != nil {
				p.GitHub = hub.Client()
			}
		})
		check("a repair", repair, 1)

		var workaround *tools
		workaround = &tools{claude: func(dir string) (string, error) {
			text := goodWorkaround
			if len(workaround.prompts) == 1 { // the tests fail then, so there is a second try
				text = strings.Replace(text, "uses ui 1", "uses nothing", 1)
			}
			gittest.Write(t, dir, "code.txt", text)
			return `{"subtype":"success","result":"Added a check.","total_cost_usd":0.25}`, nil
		}}
		runWorkaround(t, workaround, unfixed{"CVE-1"}, LoadMemory(""), tt.change, newHub())
		check("a workaround", workaround, 2)
	}
}

// What the agent found out about a vulnerability helps the one that repairs the
// update. In a public repository it could end up in the pull request, where it would
// tell attackers how to get in.
func TestOnlyPrivateRepairsKnowHowTheProjectIsAffected(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		mode   config.TriageMode
		public bool
		told   bool
	}{
		"a private repository":              {mode: config.TriageSuggest, told: true},
		"a public one":                      {mode: config.TriageSuggest, public: true},
		"the answers are for the summary":   {mode: config.TriageWatch},
		"nobody asked how they affect them": {mode: config.TriageOff},
	} {
		fake := &tools{claude: func(dir string) (string, error) {
			gittest.Write(t, dir, "code.txt", "uses ui 2\n")
			return `{"subtype":"success","result":"Moved to the new API.","total_cost_usd":0.25}`, nil
		}}
		runWith(t, fake, func(cfg *config.Config) {
			cfg.Triage.Mode = tt.mode
			cfg.Repositories[0].Test = []string{needsNewCode}
		}, func(p *Pipeline) {
			if tt.mode.Asks() {
				p.Triager = &triage.Triager{Asker: &reader{}, Budget: triage.NewBudget(5), Now: time.Now}
			}
			hub := githubtest.New(t)
			hub.Private = !tt.public
			p.GitHub = hub.Client()
		})
		if len(fake.prompts) != 1 {
			t.Fatalf("%s: the agent ran %d times", name, len(fake.prompts))
		}
		for _, text := range []string{"The page renders ui for everyone.", `"text": "uses ui 1"`} {
			if _, task, _ := strings.Cut(fake.prompts[0], "# The task"); strings.Contains(task, text) != tt.told {
				t.Errorf("%s: %q is there: %t, want %t, in:\n%s", name, text, !tt.told, tt.told, task)
			}
		}
	}
}

// The facts of a team can hold a part of a private text, and its pull request is
// public. So the agent hears that the repository is private only when GitHub says so,
// and GitHub is asked once for the texts and the facts together.
func TestTheAgentHearsThatARepositoryIsPrivateOnlyWhenGitHubSaysSo(t *testing.T) {
	t.Parallel()
	remembering := func(cfg *config.Config) { cfg.Team.Enabled = true }
	for name, tt := range map[string]struct {
		change         func(cfg *config.Config)
		public, silent bool
		offline        bool
		memory         bool
		private        bool
		told           bool
		asked          int
	}{
		"a private repository with texts":          {change: peopleKnow, private: true, told: true, asked: 1},
		"a private repository and a team's memory": {change: func(cfg *config.Config) { remembering(cfg) }, memory: true, private: true, asked: 1},
		"a private one with both":                  {change: func(cfg *config.Config) { peopleKnow(cfg); remembering(cfg) }, memory: true, private: true, told: true, asked: 1},
		"a public repository with both":            {change: func(cfg *config.Config) { peopleKnow(cfg); remembering(cfg) }, memory: true, public: true, asked: 1},
		"GitHub does not say what it is":           {change: func(cfg *config.Config) { peopleKnow(cfg); remembering(cfg) }, memory: true, silent: true, asked: 1},
		"there is no GitHub to ask":                {change: func(cfg *config.Config) { peopleKnow(cfg); remembering(cfg) }, memory: true, offline: true},
		"nothing to give and no memory":            {change: func(*config.Config) {}},
		"a team with the memory turned off":        {change: func(cfg *config.Config) { remembering(cfg); cfg.Team.Memory = false }, memory: true},
		"a team without a folder for its memory":   {change: remembering},
	} {
		cfg := config.Default()
		cfg.Repositories = []config.Repository{{Name: "acme/web"}}
		tt.change(&cfg)
		asked := 0
		pipeline := &Pipeline{Config: cfg, Log: slog.New(slog.DiscardHandler)}
		host := agent.Host{Config: cfg}
		if tt.memory {
			host.Memory = t.TempDir()
		}
		pipeline.Agent = &agent.Agent{Host: host}
		if !tt.offline {
			hub := githubtest.New(t)
			hub.Private = !tt.public
			hub.Refuse = func(r *http.Request) bool {
				if r.URL.Path != "/repos/acme/web" {
					return false
				}
				asked++
				return tt.silent
			}
			pipeline.GitHub = hub.Client()
		}
		w := &worker{pipeline: pipeline, repository: cfg.Repositories[0]}
		for range 2 { // a repair asks the agent again, and a workaround too
			notes, organization, private := w.facts(t.Context())
			if private != tt.private || (notes != "") != tt.told || (organization != "") != tt.told {
				t.Errorf("%s: got %q, %q and private %t, want the texts: %t and private %t", name, notes, organization, private, tt.told, tt.private)
			}
		}
		if asked != tt.asked {
			t.Errorf("%s: GitHub was asked %d times, want %d", name, asked, tt.asked)
		}
	}
}

// The whole memory would be lost if one exposure in its file could break it.
func TestABrokenExposureDoesNotCostTheMemory(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "memory.json")
	asker := &reader{exposure: triage.Exposures{{Region: "north", Exposure: triage.Reachable, Because: "web-public"}}}
	settings := func(cfg *config.Config) {
		peopleKnow(cfg)
		cfg.Mode, cfg.Triage.Mode = config.ModeReport, config.TriageWatch
	}
	memory := LoadMemory(path)
	runTriage(t, asker, memory, settings)
	if err := memory.Save(); err != nil {
		t.Fatal(err)
	}
	for broken, want := range map[string]triage.Exposure{
		`"exposure": "reachable"`: {Region: "north", Exposure: triage.ExposureUnknown},
		`"exposure": [{"region": "north", "exposure": "not reachable", "because": "web-public"}, {"region": "<img>", "exposure": "reachable"}]`: {Region: "north", Exposure: triage.ExposureUnknown},
	} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var saved struct {
			Answers map[string]map[string]any `json:"answers"`
		}
		if err := json.Unmarshal(data, &saved); err != nil {
			t.Fatal(err)
		}
		var changed map[string]any
		if err := json.Unmarshal([]byte("{"+broken+"}"), &changed); err != nil {
			t.Fatal(err)
		}
		for _, answer := range saved.Answers {
			answer["exposure"] = changed["exposure"]
		}
		if data, err = json.Marshal(saved); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		asked := asker.asked
		got := runTriage(t, asker, LoadMemory(path), settings)
		if asker.asked != asked || len(got.Triage.Answers) != 2 {
			t.Fatalf("%s: asked %d times more, %+v", broken, asker.asked-asked, got.Triage)
		}
		for _, answer := range got.Triage.Answers {
			if answer.Verdict == triage.Affected && (len(answer.Exposure) != 1 || answer.Exposure[0] != want) || answer.Verdict == triage.NotAffected && answer.Exposure != nil {
				t.Errorf("%s: %s has %+v", broken, answer.Package, answer.Exposure)
			}
		}
	}
}

// The list has no end date, so people have to see how old it is.
func TestTheSummaryShowsWhenTheDeploymentsWereWrittenDown(t *testing.T) {
	t.Parallel()
	page := func(cfg config.Config) string {
		t.Helper()
		var out bytes.Buffer
		if err := Summary(&out, cfg, bundle.Bundle{}); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	cfg := config.Default()
	cfg.Regions = []config.Region{{Name: "south", Facts: "Only a text."}}
	if got, without := page(cfg), page(config.Default()); got != without {
		t.Errorf("a region without a list adds something:\n%s", got)
	}
	cfg.Regions = append(cfg.Regions, config.Region{Name: "north_1", Deployed: config.Deployments{Made: "2026-12-20"}}, config.Region{Name: "west", Deployed: config.Deployments{Made: "2026-12-24"}})
	if got, want := page(cfg), "\nThe lists of deployments were made on: 2026-12-20 for north\\_1, 2026-12-24 for west.\n"; !strings.Contains(got, want) {
		t.Errorf("the page has no %q:\n%s", want, got)
	}
}
