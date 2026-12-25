package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/agent"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/githubtest"
	"github.com/yezz123/mendwire/internal/gittest"
	"github.com/yezz123/mendwire/internal/grade"
	"github.com/yezz123/mendwire/internal/memory"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/triage"
)

// watchedTools runs the programs of this computer, and remembers which ones
// were started.
type watchedTools struct {
	execx.System

	mu      sync.Mutex
	started []string
}

func (w *watchedTools) Run(ctx context.Context, command execx.Command) (string, error) {
	w.mu.Lock()
	w.started = append(w.started, command.Name)
	w.mu.Unlock()
	if command.Name == "claude" || command.Name == "mendwire-team" {
		return "", fmt.Errorf("eval questions must not start %s", command.Name)
	}
	return w.System.Run(ctx, command)
}

// gitProject makes a checkout with one commit, and returns its folder and commit.
func gitProject(t *testing.T, files map[string]string) (string, string) {
	t.Helper()
	dir := project(t, files)
	for _, args := range [][]string{
		{"init", "-q"},
		{"add", "."},
		{"-c", "user.name=t", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "x"},
	} {
		if out, err := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	head, err := exec.CommandContext(t.Context(), "git", "-C", dir, "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatal(err)
	}
	return dir, strings.TrimSpace(string(head))
}

func TestEvalQuestionsFreezesTheAdvisories(t *testing.T) {
	t.Parallel()
	var requests []string
	var mu sync.Mutex
	vulns := map[string]struct{ name, version, fixed string }{
		"GHSA-1": {"left-pad", "1.0.0", "1.0.1"}, "GHSA-3": {"left-pad", "1.0.0", ""}, "GHSA-2": {"dev-pad", "2.0.0", "2.0.1"},
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests = append(requests, r.Method+" "+r.URL.Path)
		mu.Unlock()
		switch {
		case r.URL.Path == "/v1/querybatch":
			var asked struct {
				Queries []struct {
					Package struct{ Name string }
					Version string
				}
			}
			_ = json.NewDecoder(r.Body).Decode(&asked)
			type found struct {
				ID string `json:"id"`
			}
			results := make([]map[string][]found, len(asked.Queries))
			for i, query := range asked.Queries {
				results[i] = map[string][]found{}
				for _, id := range []string{"GHSA-1", "GHSA-2", "GHSA-3"} {
					if v := vulns[id]; v.name == query.Package.Name && v.version == query.Version {
						results[i]["vulns"] = append(results[i]["vulns"], found{id})
					}
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
		case strings.HasPrefix(r.URL.Path, "/v1/vulns/"):
			id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
			v, ok := vulns[id]
			if !ok {
				http.NotFound(w, r)
				return
			}
			events := `{"introduced":"0"}`
			if v.fixed != "" {
				events += `,{"fixed":"` + v.fixed + `"}`
			}
			fmt.Fprintf(w, `{"id":%q,"summary":"Summary of %s","details":"Full text of %s.","database_specific":{"severity":"HIGH"},
				"affected":[{"package":{"ecosystem":"npm","name":%q},"ranges":[{"type":"SEMVER","events":[%s]}]}]}`, id, id, id, v.name, events)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	lock := `{"lockfileVersion":3,"packages":{
		"node_modules/left-pad":{"version":"1.0.0"},
		"node_modules/dev-pad":{"version":"2.0.0","dev":true}}}`
	dir, head := gitProject(t, map[string]string{"package-lock.json": lock, "index.js": "require('left-pad')\n"})
	config := settings(t, "version: 1\nsources: {osv: true, zero_wire: false, vendor: false, kev: false, epss: false}\nrepositories:\n  - name: acme/web\n    notes: web.md\n")
	writeFiles(t, filepath.Dir(config), map[string]string{"web.md": "Only our own staff can open this page."})

	tools := &watchedTools{}
	app := newApp(t)
	app.Runner = tools
	app.Endpoints = Endpoints{OSV: server.URL, GitHub: server.URL}
	output := filepath.Join(t.TempDir(), "web.json")
	app.do(ExitOK, "eval", "questions", dir, "--output", output, "--config", config, "--repository", "acme/web")

	info, err := os.Stat(output)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, want 0600", info.Mode().Perm())
	}
	data := read(t, output)
	for _, absent := range []string{`"label"`, `"visible"`, `"regions"`} {
		if strings.Contains(data, absent) {
			t.Errorf("the file has %s:\n%s", absent, data)
		}
	}
	root, err := os.OpenRoot(filepath.Dir(output))
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	file, err := grade.Load(root, filepath.Base(output))
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Validate(false); err != nil {
		t.Fatal(err)
	}
	if file.Commit != head || file.Notes != "Only our own staff can open this page." {
		t.Errorf("commit %q notes %q, want %q and the notes", file.Commit, file.Notes, head)
	}
	if len(file.Questions) != 2 {
		t.Fatalf("questions: %+v", file.Questions)
	}
	today := time.Now().UTC().Format(time.DateOnly)
	seen := map[string]grade.Question{}
	for _, q := range file.Questions {
		seen[q.Advisory.ID] = q
		if q.Group != "npm-left-pad" || !strings.HasPrefix(q.ID, "npm-left-pad-") || q.Pool != grade.PoolRandom || q.Fetched != today {
			t.Errorf("question %+v", q)
		}
		if q.Advisory.Summary == "" || q.Details != "Full text of "+q.Advisory.ID+"." {
			t.Errorf("%s: summary %q details %q", q.ID, q.Advisory.Summary, q.Details)
		}
		if q.Label != nil || q.Visible != nil || q.Regions != nil {
			t.Errorf("%s is labelled", q.ID)
		}
	}
	if seen["GHSA-1"].FixedVersion != "1.0.1" || seen["GHSA-3"].FixedVersion != "" || seen["GHSA-2"].ID != "" {
		t.Errorf("questions: %+v", file.Questions)
	}
	ids := []string{file.Questions[0].ID, file.Questions[1].ID}
	if ids[0] != "npm-left-pad-1" || ids[1] != "npm-left-pad-2" {
		t.Errorf("ids %v", ids)
	}

	app.do(ExitError, "eval", "questions", dir, "--output", output, "--config", config)
	if read(t, output) != data {
		t.Error("an existing output file was changed")
	}
	tools.mu.Lock()
	defer tools.mu.Unlock()
	for _, name := range tools.started {
		if name == "claude" || name == "mendwire-team" {
			t.Errorf("started %s", name)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	for _, request := range requests {
		if strings.Contains(request, "chat") || strings.Contains(request, "messages") {
			t.Errorf("a request that looks like a model: %s", request)
		}
	}
}

// evalCentral makes a central repository with two made-up projects, each with
// one question, and the arm that needs no model. It returns the configuration
// file and the folder that holds the projects as Git hosts them.
func evalCentral(t *testing.T) (configPath, hosting string) {
	t.Helper()
	hosting = t.TempDir()
	central := t.TempDir()
	for _, name := range []string{"one", "two"} {
		dir := filepath.Join(hosting, "acme", name+".git")
		gittest.Write(t, dir, "requirements.txt", "alpha-lib==1.0.0\n")
		gittest.Init(t, dir)
		visible := true
		file := grade.File{Commit: gittest.Git(t, dir, "rev-parse", "HEAD"), Questions: []grade.Question{{
			ID: name + "-1", Group: "alpha-lib", Ecosystem: "PyPI", Package: "alpha-lib", Versions: []string{"1.0.0"},
			Advisory: model.Advisory{ID: "ADV-" + name, Summary: "alpha-lib has a made-up weakness", Severity: model.SeverityHigh},
			Fetched:  "2026-12-01", Pool: grade.PoolRandom, Visible: &visible,
			Label: &grade.Label{Verdict: triage.NotSure, Reach: triage.ReachUnknown, Reason: "The labellers could not tell.", By: []string{"ana", "ben"}, Agreed: true, Version: 1},
		}}}
		data, err := json.Marshal(file)
		if err != nil {
			t.Fatal(err)
		}
		gittest.Write(t, central, "answers/"+name+".json", string(data))
	}
	configPath = filepath.Join(central, "mendwire.yml")
	gittest.Write(t, central, "mendwire.yml", `version: 1
providers: [{name: test, url: "http://127.0.0.1:1"}]
triage: {model: test/m}
tracker: {repository: acme/security}
eval:
  max_budget_usd: {weekly: 10, monthly: 10, change: 10}
  arms: [always-not-sure]
repositories:
  - {name: acme/one, answers: answers/one.json}
  - {name: acme/two, answers: answers/two.json}
`)
	return configPath, hosting + "/"
}

// stopsAtClone ends the context when a command touches the repository that it
// is named for.
type stopsAtClone struct {
	localTools

	repository string
	stop       context.CancelFunc
}

func (s stopsAtClone) Run(ctx context.Context, command execx.Command) (string, error) {
	if slices.ContainsFunc(command.Args, func(arg string) bool { return strings.Contains(arg, s.repository) }) {
		s.stop()
	}
	return s.localTools.Run(ctx, command)
}

func TestEvalWritesResultsAlsoWhenStopped(t *testing.T) {
	t.Parallel()
	configPath, hosting := evalCentral(t)
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	app := newApp(t)
	app.Runner = stopsAtClone{repository: "acme/two", stop: stop}
	app.Endpoints = Endpoints{Clone: hosting}
	output := filepath.Join(t.TempDir(), "out")
	summary := filepath.Join(t.TempDir(), "summary.md")

	code := app.Run(ctx, []string{"eval", "--config", configPath, "--output", output, "--summary", summary})

	if code != ExitError {
		t.Errorf("exit %d, want %d, like a run that is stopped", code, ExitError)
	}
	results, err := grade.ReadResults(filepath.Join(output, "eval.json"))
	if err != nil {
		t.Fatalf("eval.json cannot be read: %v", err)
	}
	if len(results.Repositories) != 2 {
		t.Fatalf("%d repositories, want 2", len(results.Repositories))
	}
	first, second := results.Repositories[0].Slots, results.Repositories[1].Slots
	if len(first) != 1 || first[0].Status != grade.Done {
		t.Errorf("the first slot is %+v, and it ran before the stop", first)
	}
	if len(second) != 1 || second[0].Status != grade.Incomplete || second[0].Reason != grade.ReasonStopped {
		t.Errorf("the second slot is %+v, want incomplete for the reason stopped", second)
	}
	if text := read(t, summary); !strings.Contains(text, "## Mendwire eval: weekly run") {
		t.Errorf("the summary is %q", text)
	}
	if entries, _ := os.ReadDir(output); len(entries) != 1 {
		t.Errorf("the folder holds %d entries, and only eval.json belongs there", len(entries))
	}
}

func TestEvalRunsTheKindThatWasAsked(t *testing.T) {
	t.Parallel()
	configPath, hosting := evalCentral(t)
	app := newApp(t)
	app.Endpoints = Endpoints{Clone: hosting}
	output := filepath.Join(t.TempDir(), "out")

	app.do(ExitOK, "eval", "--config", configPath, "--output", output, "--run", "monthly")

	results, err := grade.ReadResults(filepath.Join(output, "eval.json"))
	if err != nil {
		t.Fatal(err)
	}
	if results.Kind != "monthly" {
		t.Errorf("the kind is %q, want monthly", results.Kind)
	}
}

// Whoever pays decides what an eval may cost. Neither a file that was in the folder nor
// a project that is checked can raise it.
func TestTheCostLimitOfAnEval(t *testing.T) {
	const own = "OWN CONFIGURATION"
	for name, tt := range map[string]struct {
		budget  string // max_budget_usd in mendwire.yml
		project string // the mendwire.yml of the projects
		args    []string
		limit   string
		asked   int // of two questions for $20 each
		says    string
	}{
		"nobody sets one":            {limit: "$20.00", asked: 1},
		"nobody sets one in the own": {args: []string{"--config", own}, limit: "$20.00", asked: 1},
		"the file wants less":        {budget: "{weekly: 5}", limit: "$5.00", asked: 1},
		"the file wants more":        {budget: "{weekly: 60}", limit: "$20.00", asked: 1, says: "mendwire.yml allows $60.00 for this eval, but a file that you do not name cannot allow more than $20.00; to use its limit, add --config mendwire.yml"},
		"another run may cost more":  {budget: "{monthly: 60}", limit: "$20.00", asked: 1},
		"the user trusts the file":   {budget: "{weekly: 60}", args: []string{"--config", own}, limit: "$60.00", asked: 2},
		"the user wants more":        {args: []string{"--max-cost", "45"}, limit: "$45.00", asked: 2},
		"the user wants less":        {budget: "{weekly: 60}", args: []string{"--config", own, "--max-cost", "3"}, limit: "$3.00", asked: 1},
		"a project wants more":       {project: "version: 1\neval: {max_budget_usd: {weekly: 1000}}\n", limit: "$20.00", asked: 1},
	} {
		t.Run(name, func(t *testing.T) {
			configPath, hosting := evalCentral(t)
			for _, repository := range []string{"one", "two"} {
				answers := filepath.Join(filepath.Dir(configPath), "answers", repository+".json")
				change(t, answers, "ADV-"+repository, "CVE-2026-1")
				if tt.project != "" {
					dir := filepath.Join(hosting, "acme", repository+".git")
					gittest.Write(t, dir, "mendwire.yml", tt.project)
					gittest.Git(t, dir, "add", ".")
					gittest.Git(t, dir, "commit", "-q", "-m", "settings")
					change(t, answers, gittest.Git(t, dir, "rev-parse", "HEAD~1"), gittest.Git(t, dir, "rev-parse", "HEAD"))
				}
			}
			change(t, configPath, "triage: {model: test/m}\n", "")
			change(t, configPath, "arms: [always-not-sure]", "arms: [single]")
			budget := ""
			if tt.budget != "" {
				budget = "  max_budget_usd: " + tt.budget + "\n"
			}
			change(t, configPath, "  max_budget_usd: {weekly: 10, monthly: 10, change: 10}\n", budget)
			t.Chdir(filepath.Dir(configPath))
			claude := &fakeClaude{answer: `"answer":"not sure","reach":"unknown","reason":"Nothing in the project shows it."`, cost: 20}
			app := newApp(t)
			app.Runner, app.Endpoints = claude, Endpoints{Clone: hosting}
			args := append([]string{"eval", "--output", filepath.Join(t.TempDir(), "out")}, tt.args...)
			if index := slices.Index(args, own); index >= 0 {
				args[index] = configPath
			}

			printed := app.do(ExitOK, args...)

			contains(t, printed, "this eval may spend up to "+tt.limit, tt.says)
			if tt.says == "" && strings.Contains(printed, "cannot allow more") {
				t.Errorf("it warns about nothing:\n%s", printed)
			}
			if len(claude.prompts) != tt.asked {
				t.Errorf("%d questions were asked, want %d", len(claude.prompts), tt.asked)
			}
		})
	}
	for _, wrong := range []string{"0", "-1", "0.29", "nan", "inf"} {
		configPath, _ := evalCentral(t)
		app := newApp(t)
		app.Runner = &watchedTools{}
		contains(t, app.do(ExitError, "eval", "--config", configPath, "--output", t.TempDir(), "--max-cost", wrong), "is no limit for an eval: a question needs at least $0.30")
	}
}

func TestEvalFailsWhenAChangeRunHasNothingToAsk(t *testing.T) {
	t.Parallel()
	configPath, hosting := evalCentral(t) // its questions are in the random pool
	change(t, configPath, "arms: [always-not-sure]", "arms: [single]")
	app := newApp(t)
	app.Endpoints = Endpoints{Clone: hosting}
	output := filepath.Join(t.TempDir(), "out")

	contains(t, app.do(ExitError, "eval", "--config", configPath, "--output", output, "--run", "change"), `"pool": "enriched"`)

	if _, err := os.Stat(filepath.Join(output, "eval.json")); err == nil {
		t.Error("there is a results file, and nothing was asked")
	}
}

// change replaces a text in a file.
func change(t *testing.T, path, old, text string) {
	t.Helper()
	before := read(t, path)
	if !strings.Contains(before, old) {
		t.Fatalf("%s has no %q", path, old)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(before, old, text, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestEvalFailsBeforeItClonesWhenAModelCannotRunAnArm(t *testing.T) {
	t.Parallel()
	for arm, want := range map[string]string{
		"single":  "test/m cannot run the arm single: SHOP_KEY is not set",
		"no-code": "test/m cannot run the arm no-code: SHOP_KEY is not set",
		"team":    "test/m cannot run the arm team: the team of agents is turned on, but its program mendwire-team is not installed",
	} {
		configPath, hosting := evalCentral(t)
		change(t, configPath, `url: "http://127.0.0.1:1"`, `url: "http://127.0.0.1:1", key: SHOP_KEY`)
		change(t, configPath, "arms: [always-not-sure]", "arms: [always-not-sure, "+arm+"]")
		tools := &watchedTools{}
		app := newApp(t)
		app.Runner, app.Endpoints = noTeam{tools}, Endpoints{Clone: hosting}
		output := filepath.Join(t.TempDir(), "out")

		contains(t, app.do(ExitError, "eval", "--config", configPath, "--output", output), want)

		if len(tools.started) > 0 {
			t.Errorf("%s: %v ran, and nothing may run before the check", arm, tools.started)
		}
		if _, err := os.Stat(filepath.Join(output, "eval.json")); err == nil {
			t.Errorf("%s: there is a results file, and nothing was asked", arm)
		}
	}
}

// noTeam is a computer without mendwire-team, whatever this one has.
type noTeam struct{ *watchedTools }

func (n noTeam) Available(name string) bool {
	return name != "mendwire-team" && n.watchedTools.Available(name)
}

// readsTheDoor is a model that reads door.py, and then hands in its answer. It
// returns its address, and what it was sent.
func readsTheDoor(t *testing.T) (address string, sent func() string) {
	t.Helper()
	var mu sync.Mutex
	var bodies strings.Builder
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies.Write(body)
		mu.Unlock()
		name, arguments := "read_file", `{"path":"door.py"}`
		if strings.Contains(string(body), `"role":"tool"`) {
			name, arguments = "submit_answer", `{"answers":[{"vulnerability":"ADV-one","answer":"not sure","reach":"unknown","reason":"Nothing in the project shows it.","proof":[]}]}`
		}
		fmt.Fprintf(w, `{"choices":[{"message":{"tool_calls":[{"id":"1","function":{"name":%q,"arguments":%q}}]}}],"usage":{"cost":0.01}}`, name, arguments)
	}))
	t.Cleanup(server.Close)
	return server.URL, func() string {
		mu.Lock()
		defer mu.Unlock()
		return bodies.String()
	}
}

// The eval shows the same code to the same model as a run, so the same files
// stay closed.
func TestEvalKeepsFilesWithSecretsClosedLikeARun(t *testing.T) {
	t.Parallel()
	const door = "plum-tree-42" // no known kind of key, so only a closed file hides it
	for name, tt := range map[string]struct {
		scanners string
		extra    string
		broken   bool
		seen     bool
		status   grade.Status
		reason   grade.Reason
	}{
		"Gitleaks finds a secret":   {scanners: "{trivy: true, gitleaks: true, zizmor: true}", status: grade.Done},
		"a person accepted it":      {scanners: "{gitleaks: true}", extra: "ignore: [{id: gitleaks/stripe-access-token, reason: it is no secret}]\n", seen: true, status: grade.Done},
		"Gitleaks is off":           {scanners: "{trivy: true, zizmor: true}", seen: true, status: grade.Done},
		"Gitleaks cannot tell them": {scanners: "{gitleaks: true}", broken: true, status: grade.NotRun, reason: grade.ReasonSecretsUnknown},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			configPath, hosting := evalCentral(t)
			address, sent := readsTheDoor(t)
			dir := filepath.Join(hosting, "acme", "one.git")
			gittest.Write(t, dir, "door.py", "door_code = \""+door+"\"\n")
			gittest.Git(t, dir, "add", ".")
			gittest.Git(t, dir, "commit", "-q", "-m", "a door")
			answers := filepath.Join(filepath.Dir(configPath), "answers", "one.json")
			change(t, answers, gittest.Git(t, dir, "rev-parse", "HEAD~1"), gittest.Git(t, dir, "rev-parse", "HEAD"))
			change(t, configPath, "http://127.0.0.1:1", address)
			change(t, configPath, "arms: [always-not-sure]", "arms: [single]")
			change(t, configPath, "  - {name: acme/two, answers: answers/two.json}\n", tt.extra+"scanners: "+tt.scanners+"\n")
			docker := &fakeDocker{broken: tt.broken, file: "door.py"}
			app := newApp(t)
			app.Runner, app.Endpoints = docker, Endpoints{Clone: hosting}
			output, summary := filepath.Join(t.TempDir(), "out"), filepath.Join(t.TempDir(), "summary.md")

			printed := app.do(ExitOK, "eval", "--config", configPath, "--output", output, "--summary", summary)

			results, err := grade.ReadResults(filepath.Join(output, "eval.json"))
			if err != nil {
				t.Fatal(err)
			}
			if slot := results.Repositories[0].Slots[0]; slot.Status != tt.status || slot.Reason != tt.reason {
				t.Errorf("%s %s, want %s %s", slot.Status, slot.Reason, tt.status, tt.reason)
			}
			if seen := strings.Contains(sent(), door); seen != tt.seen || tt.broken && sent() != "" {
				t.Errorf("the model saw the file: %t, want %t; it was sent:\n%s", seen, tt.seen, sent())
			}
			if text := printed + read(t, summary) + read(t, filepath.Join(output, "eval.json")); strings.Contains(text, leaked) {
				t.Errorf("the secret is in the output:\n%s", text)
			}
			for _, image := range docker.images {
				if !strings.Contains(image, "/gitleaks:") {
					t.Errorf("the eval started %s, and it needs only Gitleaks", image)
				}
			}
		})
	}
}

func TestEvalQuestionsWriteOnePackageInOneSpelling(t *testing.T) {
	t.Parallel()
	finding := func(name, version, advisory string) model.Finding {
		return model.Finding{
			Component: model.Component{Ecosystem: "PyPI", Name: name, Version: version},
			Advisory:  model.Advisory{ID: advisory, Summary: "A made-up weakness", Severity: model.SeverityHigh},
		}
	}
	questions, err := freezeQuestions(t.Context(), []model.Finding{
		finding("Alpha_Lib", "1.0.0", "ADV-1"), finding("alpha-lib", "2.0.0", "ADV-1"), finding("alpha.lib", "2.0.0", "ADV-2"), finding("beta-lib", "1.0.0", "ADV-1"),
	}, nil, "2026-12-24")
	if err != nil {
		t.Fatal(err)
	}
	if len(questions) != 3 {
		t.Fatalf("%d questions, want 3: %+v", len(questions), questions)
	}
	spelled := map[string][]string{}
	for _, q := range questions {
		spelled[q.Package+" in "+q.Group] = append(spelled[q.Package+" in "+q.Group], q.ID)
		if q.Advisory.ID == "ADV-1" && q.Package != "beta-lib" && !slices.Equal(q.Versions, []string{"1.0.0", "2.0.0"}) {
			t.Errorf("%s has the versions %v, want those of both spellings", q.ID, q.Versions)
		}
	}
	if len(spelled) != 2 {
		t.Errorf("the packages and groups are %v, want one for each package", spelled)
	}
	if err := (grade.File{Commit: strings.Repeat("a", 40), Questions: questions}).Validate(false); err != nil {
		t.Errorf("the command would refuse its own file: %v", err)
	}
}

func TestEvalRefusesAnUnknownKind(t *testing.T) {
	t.Parallel()
	configPath, hosting := evalCentral(t)
	app := newApp(t)
	app.Endpoints = Endpoints{Clone: hosting}
	output := filepath.Join(t.TempDir(), "out")

	text := app.do(ExitError, "eval", "--config", configPath, "--output", output, "--run", "daily")

	contains(t, text, "weekly", "monthly", "change", "daily")
	if _, err := os.Stat(output); err == nil {
		t.Error("the output folder was made for a kind that does not exist")
	}
}

func TestEvalNeedsAnOutputFolder(t *testing.T) {
	t.Parallel()
	configPath, _ := evalCentral(t)
	app := newApp(t)
	contains(t, app.do(ExitError, "eval", "--config", configPath), "output")
}

func TestEvalRemovesTheResultsOfAnEarlierRunWhenItCannotRun(t *testing.T) {
	t.Parallel()
	configPath, hosting := evalCentral(t)
	if err := os.WriteFile(filepath.Join(filepath.Dir(configPath), "answers", "one.json"), []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	app := newApp(t)
	app.Endpoints = Endpoints{Clone: hosting}
	output := t.TempDir()
	stale := filepath.Join(output, "eval.json")
	if err := os.WriteFile(stale, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}

	app.do(ExitError, "eval", "--config", configPath, "--output", output)

	if _, err := os.Stat(stale); err == nil {
		t.Error("the file of an earlier run is still there, and a reader would take it for this run")
	}
}

func TestTheEvalNeverUsesTheTeamMemoryOfThisComputer(t *testing.T) {
	t.Parallel()
	app, folder := newApp(t), t.TempDir()
	app.Getenv = environment(map[string]string{teamVariable: folder})
	trace := &agent.Trace{}
	cfg := config.Default()
	cfg.Repositories = []config.Repository{{Name: "Acme/Web"}, {Name: "acme/api"}}
	closed := []memory.Fact{{Kind: memory.Decision, Text: "The update was closed.", Link: "https://github.com/acme/web/pull/1", Learned: day(1)}}
	if err := memory.Decide(folder, "acme/web", closed, time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := app.host(cfg).Decisions; got != nil {
		t.Errorf("without a team, it still reads the decisions %+v", got)
	}
	cfg.Team.Enabled = true
	if got := app.host(cfg).Decisions; !slices.Equal(got.About("acme/web"), closed) || len(got.About("acme/api")) > 0 {
		t.Errorf("a real run gets the decisions %+v", got)
	}

	built := app.evalHost()(cfg, "", nil, trace)
	if built.Memory != "" || len(built.Decisions) > 0 {
		t.Errorf("an arm without a memory got %q and %+v", built.Memory, built.Decisions)
	}
	if built.Trace != trace || built.Plant != nil {
		t.Errorf("the host did not get the trace and the facts that the eval passed")
	}
	plant := []memory.Fact{{Kind: memory.Entry, Text: "a fact"}}
	built = app.evalHost()(config.Default(), "/scratch/memory", plant, trace)
	if built.Memory != "/scratch/memory" || !slices.Equal(built.Plant, plant) {
		t.Errorf("the host got the memory %q and the facts %v, not what the eval passed", built.Memory, built.Plant)
	}
}

// reportApp returns an App that talks to a made-up GitHub, and the folder of a
// central repository whose tracker is acme/security.
func reportApp(t *testing.T) (app *testApp, server *githubtest.Server, configPath string) {
	t.Helper()
	server = githubtest.New(t)
	app = newApp(t)
	app.Endpoints.GitHub = server.URL()
	app.Getenv = environment(map[string]string{"GITHUB_TOKEN": githubtest.Token})
	return app, server, settings(t, "version: 1\ntracker: {repository: acme/security}\nproviders: [{name: test, url: \"http://127.0.0.1:1\", prices: [{model: m, input: 0, output: 0}]}]\n")
}

// writeEval writes eval.json into a new folder.
func writeEval(t *testing.T, results grade.Results) string {
	t.Helper()
	dir := t.TempDir()
	data, err := json.Marshal(results)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "eval.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// weekly returns the results of a weekly run with one slot.
func weekly(repository string, counts grade.Counts) grade.Results {
	slot := grade.Slot{Model: "test/m", Arm: "single", Repeat: 1, Status: grade.Done, Counts: counts}
	arm := grade.ArmSummary{Model: "test/m", Arm: "single", Total: 2, Same: 1, RandomTotal: 2, RandomSame: 1, Dangerous: counts.Dangerous, Eligible: 2, EligibleAll: 2}
	return grade.Results{
		Kind: "weekly", Mendwire: "dev", Started: time.Date(2026, 12, 1, 6, 0, 0, 0, time.UTC), Models: []string{"test/m"},
		Repositories: []grade.RepositoryResult{{Name: repository, Slots: []grade.Slot{slot}, Arms: []grade.ArmSummary{arm}}},
		Arms:         []grade.ArmSummary{arm},
	}
}

func TestEvalReportPostsAndFailsOnTheGate(t *testing.T) {
	t.Parallel()
	app, server, configPath := reportApp(t)
	input := writeEval(t, weekly("acme/shop", grade.Counts{Same: 1, Dangerous: 1}))

	text := app.do(ExitError, "eval", "report", "--config", configPath, "--input", input)

	if len(server.Issues) != 1 || len(server.Issues[0].Comments) != 1 {
		t.Fatalf("%d issues, but the comment should be posted before the failure", len(server.Issues))
	}
	if body := server.Issues[0].Comments[0].Body; !strings.Contains(body, "## Mendwire eval: weekly run") || !strings.Contains(body, "acme/shop") {
		t.Errorf("the comment is %q", body)
	}
	contains(t, text, "test/m", "single", "1 dangerous answer")
}

func TestEvalReportPassesWhenTheGatePasses(t *testing.T) {
	t.Parallel()
	app, server, configPath := reportApp(t)
	input := writeEval(t, weekly("acme/shop", grade.Counts{Same: 2}))

	app.do(ExitOK, "eval", "report", "--config", configPath, "--input", input)

	if len(server.Issues) != 1 || len(server.Issues[0].Comments) != 1 {
		t.Errorf("the comment was not posted")
	}
}

func TestEvalReportCommentsOnThePullRequest(t *testing.T) {
	t.Parallel()
	app, server, configPath := reportApp(t)
	input := writeEval(t, weekly("acme/shop", grade.Counts{Same: 2}))

	app.do(ExitOK, "eval", "report", "--config", configPath, "--input", input, "--pull-request", "9")

	if got := server.PullComments[9]; len(got) != 1 || !strings.Contains(got[0].Body, "Mendwire eval") {
		t.Errorf("the comments on the pull request are %+v", got)
	}
	if len(server.Issues) != 0 || server.Writes != 1 {
		t.Errorf("%d issues and %d writes: a pull request needs no issue and no label", len(server.Issues), server.Writes)
	}
}

// GitHub numbers the pull requests of each repository on their own.
func TestEvalReportRefusesAPullRequestOfAnotherRepository(t *testing.T) {
	t.Parallel()
	app, server, configPath := reportApp(t)
	input := writeEval(t, weekly("acme/shop", grade.Counts{Same: 2}))
	report := []string{"eval", "report", "--config", configPath, "--input", input, "--pull-request", "9"}

	app.Getenv = environment(map[string]string{hereVariable: "acme/shop", writeTokenVariable: githubtest.Token})
	contains(t, app.do(ExitError, report...), "acme/shop", "acme/security")
	if server.Writes != 0 {
		t.Errorf("%d writes, want none", server.Writes)
	}

	app.Getenv = environment(map[string]string{hereVariable: "Acme/Security", "GITHUB_TOKEN": githubtest.Token})
	app.do(ExitOK, report...)
	if len(server.PullComments[9]) != 1 {
		t.Error("the comment is missing in the repository of the tracker")
	}
}

func TestEvalReportRefusesAPullRequestBelowOne(t *testing.T) {
	t.Parallel()
	app, server, configPath := reportApp(t)
	input := writeEval(t, weekly("acme/shop", grade.Counts{Same: 2}))
	for _, number := range []string{"0", "-3"} {
		contains(t, app.do(ExitError, "eval", "report", "--config", configPath, "--input", input, "--pull-request", number), "pull-request")
	}
	if server.Writes != 0 {
		t.Errorf("%d writes", server.Writes)
	}
}

func TestEvalReportRejectsAForgedFile(t *testing.T) {
	t.Parallel()
	app, server, configPath := reportApp(t)
	results := weekly("acme/shop", grade.Counts{Same: 2})
	results.Repositories[0].Slots[0].Arm = "a-made-up-arm"
	input := writeEval(t, results)

	app.do(ExitError, "eval", "report", "--config", configPath, "--input", input)

	if server.Writes != 0 || len(server.Issues) != 0 {
		t.Errorf("%d writes and %d issues: a refused file posts nothing", server.Writes, len(server.Issues))
	}
}

func TestEvalReportRejectsAMissingFile(t *testing.T) {
	t.Parallel()
	app, server, configPath := reportApp(t)
	app.do(ExitError, "eval", "report", "--config", configPath, "--input", t.TempDir())
	if server.Writes != 0 {
		t.Errorf("%d writes", server.Writes)
	}
}

func TestEvalReportCannotBeUsedToMentionPeopleOrLink(t *testing.T) {
	t.Parallel()
	app, server, configPath := reportApp(t)
	input := writeEval(t, weekly("@everyone [x](https://evil.test/a) <b>x</b>", grade.Counts{Same: 2}))

	app.do(ExitOK, "eval", "report", "--config", configPath, "--input", input)

	body := server.Issues[0].Comments[0].Body
	for _, bad := range []string{"@everyone", "](https://evil.test", "<b>"} {
		if strings.Contains(body, bad) {
			t.Errorf("the comment keeps %q:\n%s", bad, body)
		}
	}
}

func TestEvalQuestionsStillWorksBesideTheEval(t *testing.T) {
	t.Parallel()
	app := newApp(t)
	contains(t, app.do(ExitOK, "eval", "--help"), "questions", "report", "--run")
}

func TestEvalReportRefusesAPublicTracker(t *testing.T) {
	t.Parallel()
	app, server, configPath := reportApp(t)
	server.Private = false
	input := writeEval(t, weekly("acme/shop", grade.Counts{Same: 2}))
	for _, extra := range [][]string{nil, {"--pull-request", "9"}} {
		contains(t, app.do(ExitError, append([]string{"eval", "report", "--config", configPath, "--input", input}, extra...)...), "allow_public")
	}
	if server.Writes != 0 {
		t.Errorf("%d writes to a public tracker", server.Writes)
	}
}

func TestEvalRefusesToRunWithTheWriteToken(t *testing.T) {
	t.Parallel()
	configPath, hosting := evalCentral(t)
	app := newApp(t)
	app.Endpoints = Endpoints{Clone: hosting}
	app.Getenv = environment(map[string]string{writeTokenVariable: "a-token"})
	output := filepath.Join(t.TempDir(), "out")

	contains(t, app.do(ExitError, "eval", "--config", configPath, "--output", output), writeTokenVariable)

	if _, err := os.Stat(output); err == nil {
		t.Error("the eval started although the write token is set")
	}
}

func TestEvalReportKeepsAForgedModelNameOutOfTheErrorAndTheLog(t *testing.T) {
	t.Parallel()
	app, _, configPath := reportApp(t)
	forged := "evil\n::error::x\r\n" + strings.Repeat("m", 10_000)
	results := weekly("acme/shop", grade.Counts{Same: 1, Dangerous: 1})
	results.Repositories[0].Slots[0].Model = forged
	input := writeEval(t, results)

	text := app.do(ExitError, "eval", "report", "--config", configPath, "--input", input)

	if len(text) > 5000 {
		t.Errorf("the output has %d bytes", len(text))
	}
	for line := range strings.SplitSeq(text, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "::") || strings.HasPrefix(line, "x") {
			t.Errorf("the forged name made a line of its own: %q", line)
		}
	}
}

func TestACutReportStillHoldsTheTableOfAllRepositories(t *testing.T) {
	t.Parallel()
	app, server, configPath := reportApp(t)
	results := weekly("acme/shop-0", grade.Counts{Same: 2})
	for i := 1; i < 300; i++ {
		repository := results.Repositories[0]
		repository.Name = fmt.Sprintf("acme/shop-%d-%s", i, strings.Repeat("x", 60))
		results.Repositories = append(results.Repositories, repository)
	}
	input := writeEval(t, results)

	app.do(ExitOK, "eval", "report", "--config", configPath, "--input", input)

	body := server.Issues[0].Comments[0].Body
	if !strings.Contains(body, "left out") || !strings.Contains(body, "### All repositories") {
		t.Errorf("the comment (%d bytes) lacks the cut note or the table of all repositories", len(body))
	}
}

func TestEvalDropsTheResultsOfAnEarlierRunBeforeAnythingCanFail(t *testing.T) {
	t.Parallel()
	configPath, hosting := evalCentral(t)
	for name, setup := range map[string]func(app *testApp) string{
		"a bad configuration": func(*testApp) string { return filepath.Join(t.TempDir(), "missing.yml") },
		"the write token": func(app *testApp) string {
			app.Getenv = environment(map[string]string{writeTokenVariable: "a-token"})
			return configPath
		},
	} {
		app := newApp(t)
		app.Endpoints = Endpoints{Clone: hosting}
		output := t.TempDir()
		stale := filepath.Join(output, "eval.json")
		if err := os.WriteFile(stale, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		app.do(ExitError, "eval", "--config", setup(app), "--output", output)
		if _, err := os.Stat(stale); err == nil {
			t.Errorf("%s: the file of an earlier run is still there", name)
		}
	}
}

func TestEvalReportPrintsNoAddressWhenThePostFailsAndListsTheGate(t *testing.T) {
	t.Parallel()
	app, server, configPath := reportApp(t)
	server.Refuse = func(r *http.Request) bool { return strings.HasSuffix(r.URL.Path, "/comments") }
	input := writeEval(t, weekly("acme/shop", grade.Counts{Same: 1, Dangerous: 1}))

	text := app.do(ExitError, "eval", "report", "--config", configPath, "--input", input)

	if strings.Contains(text, "https://github.test/") {
		t.Errorf("an address is printed, but no comment is there:\n%s", text)
	}
	contains(t, text, "1 dangerous answer")
}

// These tests change the working folder, so they cannot run in parallel.

func TestEvalWithAnEmptyOutputLeavesTheWorkingFolderAlone(t *testing.T) {
	configPath, hosting := evalCentral(t)
	here := t.TempDir()
	t.Chdir(here)
	if err := os.WriteFile("eval.json", []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	app := newApp(t)
	app.Endpoints = Endpoints{Clone: hosting}

	contains(t, app.do(ExitError, "eval", "--config", configPath, "--output", ""), "--output")

	if read(t, filepath.Join(here, "eval.json")) != "{}" {
		t.Error("the eval.json of the working folder is gone or changed")
	}
}

func TestEvalReportWithAnEmptyInputReadsNothingFromTheWorkingFolder(t *testing.T) {
	app, server, configPath := reportApp(t)
	t.Chdir(writeEval(t, weekly("acme/shop", grade.Counts{Same: 2})))

	contains(t, app.do(ExitError, "eval", "report", "--config", configPath, "--input", ""), "--input")

	if server.Writes != 0 {
		t.Errorf("%d writes: a file of the working folder was posted", server.Writes)
	}
}
