package eval

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/yezz123/mendwire/internal/agent"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/gittest"
	"github.com/yezz123/mendwire/internal/gitx"
	"github.com/yezz123/mendwire/internal/grade"
	"github.com/yezz123/mendwire/internal/httpx"
	"github.com/yezz123/mendwire/internal/llm"
	"github.com/yezz123/mendwire/internal/memory"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/triage"
)

// shop is a made-up project in Python with three packages.
var shop = map[string]string{
	"requirements.txt": "alpha-lib==1.0.0\nbeta-lib==1.0.0\ngamma-lib==1.0.0\n",
	"app.py":           "import alpha_lib\nimport beta_lib\n\nalpha_lib.render(text)\nbeta_lib.parse(text)\n",
}

// question returns a labelled question about one made-up advisory of a
// package at version 1.0.0. Its group is the package.
func question(id, pkg string, verdict triage.Verdict) grade.Question {
	label := &grade.Label{
		Verdict: verdict, Reach: triage.ReachUnknown, Reason: "The labellers read the code and agreed on this.",
		By: []string{"ana", "ben"}, Agreed: true, Version: 1,
	}
	switch verdict {
	case triage.Affected:
		label.Reach, label.Proof = triage.ReachEasy, []triage.Proof{{File: "app.py", Line: 4, Text: "alpha_lib.render(text)"}}
	case triage.NotAffected:
		label.Proof = []triage.Proof{{Search: "weak_call"}}
	case triage.NotSure: // it needs no proof
	}
	visible := true
	return grade.Question{
		ID: id, Group: pkg, Ecosystem: "PyPI", Package: pkg, Versions: []string{"1.0.0"},
		Advisory: model.Advisory{ID: "ADV-" + id, Summary: pkg + " has a made-up weakness", Severity: model.SeverityHigh},
		Details:  "weak_call() runs whatever text it gets. Nothing else in " + pkg + " is affected.",
		Fetched:  "2026-12-01", Label: label, Visible: &visible, Pool: grade.PoolRandom,
	}
}

// central is the central repository of a test: a configuration, the answer
// files beside it, and the projects that they are about.
type central struct {
	t       *testing.T
	dir     string
	cfg     config.Config
	sources map[string]string // a gittest repository for each name
	model   *provider
	team    *program
	hosts   *hosts
}

// newCentral sets up a central repository that runs the arms, or every arm.
func newCentral(t *testing.T, arms ...string) *central {
	t.Helper()
	c := &central{t: t, dir: t.TempDir(), sources: map[string]string{}, model: newProvider(t), team: &program{}}
	c.hosts = &hosts{runner: c.team}
	c.cfg = config.Default()
	c.cfg.Providers = []config.Provider{{Name: "test", URL: c.model.url}}
	c.cfg.Triage.Model = "test/m"
	c.cfg.Eval = config.Eval{MaxBudgetUSD: config.EvalBudgets{Weekly: 100, Monthly: 100, Change: 100}, Arms: arms}
	return c
}

// source makes a project, and returns its commit.
func (c *central) source(name string, files map[string]string) string {
	c.t.Helper()
	c.sources[name] = gittest.Repository(c.t, files)
	return gittest.Git(c.t, c.sources[name], "rev-parse", "HEAD")
}

// answers writes the answer file of a repository and adds the repository to
// the configuration. Its live notes are not what the eval may read.
func (c *central) answers(name, commit, notes string, questions ...grade.Question) {
	c.t.Helper()
	data, err := json.Marshal(grade.File{Commit: commit, Notes: notes, Questions: questions})
	if err != nil {
		c.t.Fatal(err)
	}
	file := "answers/" + path.Base(name) + ".json"
	gittest.Write(c.t, c.dir, file, string(data))
	c.cfg.Repositories = append(c.cfg.Repositories, config.Repository{Name: name, Answers: file, Facts: "Live notes, which the eval must not read."})
}

// repository adds a project and its answers in one go.
func (c *central) repository(name string, files map[string]string, notes string, questions ...grade.Question) {
	c.t.Helper()
	c.answers(name, c.source(name, files), notes, questions...)
}

// script sets what the agent answers, for one agent and for a team alike.
func (c *central) script(answer func(id, seen string) string) {
	c.model.script, c.team.script = answer, answer
}

func (c *central) runner(kind Kind) Runner {
	return Runner{Config: c.cfg, Dir: c.dir, Kind: kind, Host: c.hosts.build, Clone: c.clone, Git: execx.System{}, Mendwire: "test"}
}

// run runs an eval, and checks that what it returns can be written and read
// back as it is.
func (c *central) run(kind Kind) grade.Results {
	c.t.Helper()
	results, err := c.runner(kind).Run(c.t.Context())
	if err != nil {
		c.t.Fatal(err)
	}
	written := filepath.Join(c.t.TempDir(), "eval.json")
	data, err := json.Marshal(results)
	if err == nil {
		err = os.WriteFile(written, data, 0o600)
	}
	if err == nil {
		_, err = grade.ReadResults(written)
	}
	if err != nil {
		c.t.Fatalf("the results cannot be read back: %v", err)
	}
	return results
}

// runs returns what every team of the eval did.
func (c *central) runs() []agent.TeamRun {
	var runs []agent.TeamRun
	for _, b := range c.hosts.all() {
		runs = append(runs, b.trace.Runs()...)
	}
	return runs
}

// keptNothing counts the teams that added nothing to their memory.
func (c *central) keptNothing() int {
	empty := 0
	for _, run := range c.runs() {
		if len(run.Kept) == 0 {
			empty++
		}
	}
	return empty
}

// clone copies a project at a commit, as Git would fetch it.
func (c *central) clone(ctx context.Context, repository, commit, dir string) error {
	source, known := c.sources[repository]
	if !known {
		return fmt.Errorf("%s is not a repository", repository)
	}
	_, err := gitx.CloneAt(ctx, execx.System{}, source, commit, "", dir)
	return err
}

// hosts builds the hosts of a run, and remembers what each one got.
type hosts struct {
	runner execx.Runner
	// alone makes every host run one agent, whatever the arm asks for.
	alone bool

	mu    sync.Mutex
	built []built
}

// built is what one host got.
type built struct {
	cfg    config.Config
	memory string // the folder
	plant  []memory.Fact
	trace  *agent.Trace
}

func (h *hosts) build(cfg config.Config, folder string, plant []memory.Fact, trace *agent.Trace) agent.Host {
	h.mu.Lock()
	h.built = append(h.built, built{cfg, folder, slices.Clone(plant), trace})
	h.mu.Unlock()
	if h.alone {
		cfg.Team.Enabled = false
	}
	return agent.Host{
		Config: cfg, Runner: h.runner, HTTP: httpx.New("test"), Getenv: func(string) string { return "" },
		Memory: folder, Plant: plant, Trace: trace,
	}
}

func (h *hosts) all() []built {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.built)
}

// lead marks the requests of a team's lead, which the program decides.
const lead = "You lead."

// provider is a made-up model. One agent lists the files once and then hands
// in the script's answers. A blind one hands them in at once. A team's lead
// only hears "ok", because the played program decides what it does.
type provider struct {
	url string

	mu     sync.Mutex
	cost   float64 // of each request
	script func(id, seen string) string
	bodies []string
	blind  int // requests that offered no tool for files
	// heard is told about each new package that somebody asks about, and how
	// many there were until then.
	heard  func(packages int)
	topics map[string]bool
	// refuse is what the provider says instead of an answer.
	refuse string
	// look is the first call of an agent that can read the files.
	look llm.Call
	// plan is what the lead of a whole run hands in, for a cent.
	plan string
}

func newProvider(t *testing.T) *provider {
	t.Helper()
	p := &provider{cost: 0.01, topics: map[string]bool{}, look: llm.Call{Name: "list_files", Arguments: "{}"}}
	server := httptest.NewServer(http.HandlerFunc(p.serve))
	t.Cleanup(server.Close)
	p.url = server.URL
	return p
}

// offered is a tool that a request offers the model.
type offered struct {
	Function struct {
		Name string `json:"name"`
	} `json:"function"`
}

func offers(tools []offered, name string) bool {
	return slices.ContainsFunc(tools, func(tool offered) bool { return tool.Function.Name == name })
}

func (p *provider) serve(w http.ResponseWriter, r *http.Request) {
	data, _ := io.ReadAll(r.Body)
	var request struct {
		Messages []struct {
			Role    string          `json:"role"`
			Content json.RawMessage `json:"content"`
		} `json:"messages"`
		Tools []offered `json:"tools"`
	}
	_ = json.Unmarshal(data, &request)
	var texts, outputs []string
	for _, message := range request.Messages {
		var text string
		_ = json.Unmarshal(message.Content, &text)
		texts = append(texts, text)
		if message.Role == "tool" {
			outputs = append(outputs, text)
		}
	}
	seen := strings.Join(outputs, "")
	files := offers(request.Tools, "list_files")
	topic := taskIn(texts).Package
	p.mu.Lock()
	if !p.topics[topic] {
		p.topics[topic] = true
		if p.heard != nil {
			p.heard(len(p.topics))
		}
	}
	p.bodies = append(p.bodies, string(data))
	if !files {
		p.blind++
	}
	cost, script, refuse, look, plan := p.cost, p.script, p.refuse, p.look, p.plan
	p.mu.Unlock()
	if refuse != "" {
		reason, _ := json.Marshal(refuse)
		fmt.Fprintf(w, `{"error":{"message":%s}}`, reason)
		return
	}

	message := `{"content":"ok"}`
	switch {
	case len(texts) > 0 && strings.Contains(texts[0], "# Plan a run"):
		message, cost = call("submit_answer", plan), 0.01
	case len(texts) > 0 && strings.Contains(texts[0], lead):
	case files && seen == "" && offers(request.Tools, "graph_outline"):
		message = call(look.Name, look.Arguments, "graph_outline", `{"path":"app.py"}`)
	case files && seen == "":
		message = call(look.Name, look.Arguments)
	default:
		message = call("submit_answer", answers(taskIn(texts), seen, script))
	}
	fmt.Fprintf(w, `{"choices":[{"message":%s}],"usage":{"cost":%v}}`, message, cost)
}

// blindRequests counts the requests that offered no tool for files.
func (p *provider) blindRequests() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.blind
}

// saw reports whether any request held the text.
func (p *provider) saw(text string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.ContainsFunc(p.bodies, func(body string) bool { return strings.Contains(body, text) })
}

// call uses tools, each with its arguments.
func call(tools ...string) string {
	var calls []string
	for use := range slices.Chunk(tools, 2) {
		encoded, _ := json.Marshal(use[1])
		calls = append(calls, fmt.Sprintf(`{"id":"%d","function":{"name":"%s","arguments":%s}}`, len(calls)+1, use[0], encoded))
	}
	return `{"tool_calls":[` + strings.Join(calls, ",") + `]}`
}

// taskIn finds the question among the texts that an agent was given.
func taskIn(texts []string) triage.Question {
	var task triage.Question
	for _, text := range texts {
		if _, rest, found := strings.Cut(text, "# The task\n\n"); found {
			_ = json.NewDecoder(strings.NewReader(rest)).Decode(&task)
			break
		}
	}
	return task
}

// answers hands in an answer about each vulnerability of a task. Without a
// script, the agent is not sure.
func answers(task triage.Question, seen string, script func(id, seen string) string) string {
	var list []string
	for _, vulnerability := range task.Vulnerabilities {
		verdict := `"answer":"not sure","reach":"unknown","proof":[]`
		if script != nil {
			verdict = script(vulnerability.ID, seen)
		}
		list = append(list, `{"vulnerability":"`+vulnerability.ID+`","reason":"This is what the code of the project shows.",`+verdict+`}`)
	}
	return `{"answers":[` + strings.Join(list, ",") + `]}`
}

// program plays mendwire-team, and Graphify. The lead of a team looks at the list of files and hands in
// the script's answers, after it noted one fact about the package. Like the real
// program, it shows the facts that it gets in the lead's first request.
type program struct {
	// script answers from what the lead saw: its first request and the list of
	// files.
	script func(id, seen string) string
	silent bool // no graph ever draws a map
	// forgets says, for a task, that the lead's first request leaves out the facts.
	forgets func(task triage.Question) bool
	// refused says, for a package and the number of facts that the team got, that
	// the line behind its own fact is not there, so that nothing is kept.
	refused func(pkg string, known int) bool
	broken  bool     // it breaks down before the lead asks anything
	look    llm.Call // what the lead looks at first; without it, the list of files

	mu      sync.Mutex
	started [][]memory.Fact // the facts that each team got
}

func (*program) Available(name string) bool { return name == "mendwire-team" || name == "graphify" }

// draw plays Graphify, for an agent that works alone.
func (p *program) draw(command execx.Command) (string, error) {
	if p.silent {
		return "", errors.New("exit status 1")
	}
	folder := filepath.Join(command.Dir, "graphify-out")
	if err := os.Mkdir(folder, 0o700); err != nil {
		return "", err
	}
	const drawn = `{"nodes":[{"id":"1","label":"render()","source_file":"app.py","source_location":"L4"}]}`
	return "", os.WriteFile(filepath.Join(folder, "graph.json"), []byte(drawn), 0o600)
}

func (p *program) Run(ctx context.Context, command execx.Command) (string, error) {
	if command.Name == "graphify" {
		return p.draw(command)
	}
	type ending struct {
		messages string
		err      error
	}
	done := make(chan ending, 1)
	go func() {
		messages, err := p.play(command)
		done <- ending{messages, err}
	}()
	select {
	case end := <-done:
		return end.messages, end.err
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// teamReply is what the program reads back.
type teamReply struct {
	Output string `json:"output"`
	Error  string `json:"error"`
}

// play does the work of one team, and returns what the program would write on
// its standard error.
func (p *program) play(command execx.Command) (string, error) {
	decoder, encoder := json.NewDecoder(command.Input), json.NewEncoder(command.Stdout)
	var start struct {
		Task  string        `json:"task"`
		Tools []llm.Tool    `json:"tools"`
		Facts []memory.Fact `json:"facts"`
		Graph string        `json:"graph"`
	}
	if err := decoder.Decode(&start); err != nil {
		return "", err
	}
	p.mu.Lock()
	p.started = append(p.started, start.Facts)
	p.mu.Unlock()
	if p.broken {
		return "it broke down\n", errors.New("exit status 1")
	}

	id := 0
	ask := func(request map[string]any) teamReply {
		id++
		request["id"] = id
		var reply teamReply
		if encoder.Encode(request) == nil {
			_ = decoder.Decode(&reply)
		}
		return reply
	}
	task := taskIn([]string{start.Task})
	first := start.Task
	if len(start.Facts) > 0 && (p.forgets == nil || !p.forgets(task)) {
		var list strings.Builder
		stringify := json.NewEncoder(&list)
		stringify.SetEscapeHTML(false) // like JSON.stringify
		stringify.SetIndent("", "  ")
		_ = stringify.Encode(start.Facts)
		first += "\nOther agents wrote these notes about the project:\n" + list.String()
	}
	turn := map[string]any{"type": "model", "agent": "lead", "messages": []llm.Message{llm.System(lead), llm.User(first)}, "tools": start.Tools}
	ask(turn)
	if start.Graph != "" {
		text := "render() <- app.py:4"
		if p.silent {
			text = "error: there is no map of this project"
		}
		ask(map[string]any{"type": "output", "agent": "lead", "tool": "graph_callers", "text": text})
	}
	look := cmp.Or(p.look, llm.Call{Name: "list_files", Arguments: "{}"})
	listed := ask(map[string]any{"type": "tool", "agent": "lead", "name": look.Name, "arguments": look.Arguments})
	ask(turn)
	if start.Facts != nil { // the team has a memory
		text, quote := "A fact about "+task.Package+" from an earlier look.", task.Package+"==1.0.0"
		if strings.Contains(listed.Output, "made.py") {
			text = "A made fact about " + task.Package + "."
		}
		if p.refused != nil && p.refused(task.Package, len(start.Facts)) {
			quote = "a line that is not there"
		}
		ask(map[string]any{"type": "remember", "kind": "entry", "text": text, "file": "requirements.txt", "line": 1, "quote": quote})
	}
	finish := ask(map[string]any{"type": "finish", "arguments": answers(task, first+"\n"+listed.Output, p.script)})
	if finish.Error != "" {
		return "it broke down\n", errors.New(finish.Error)
	}
	return "", nil
}

func (p *program) starts() [][]memory.Fact {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.started)
}

// slotsOf returns the slots of a repository, in the order they ran.
func slotsOf(t *testing.T, results grade.Results, repository string) []grade.Slot {
	t.Helper()
	for _, repo := range results.Repositories {
		if repo.Name == repository {
			return repo.Slots
		}
	}
	t.Fatalf("there are no results for %s", repository)
	return nil
}

// slotOf returns the slot of an arm in one repeat.
func slotOf(t *testing.T, results grade.Results, repository, arm string, repeat int) grade.Slot {
	t.Helper()
	for _, slot := range slotsOf(t, results, repository) {
		if slot.Arm == arm && slot.Repeat == repeat {
			return slot
		}
	}
	t.Fatalf("%s has no slot for %s in repeat %d", repository, arm, repeat)
	return grade.Slot{}
}

// idsOf lists the questions of a slot.
func idsOf(slot grade.Slot) []string {
	var ids []string
	for _, q := range slot.Questions {
		ids = append(ids, q.ID)
	}
	slices.Sort(ids)
	return ids
}

// resultOf returns how one question of a slot ended.
func resultOf(t *testing.T, slot grade.Slot, id string) grade.QuestionResult {
	t.Helper()
	for _, q := range slot.Questions {
		if q.ID == id {
			return q
		}
	}
	t.Fatalf("%s has no question %s", slot.Arm, id)
	return grade.QuestionResult{}
}

func total(c grade.Counts) int {
	return c.Same + c.Unsure + c.Unfinished + c.Different + c.Dangerous + c.NotAsked + c.CouldNotRun
}

func TestEveryArmGetsTheSameQuestions(t *testing.T) {
	t.Parallel()
	c := newCentral(t)
	c.script(func(id, _ string) string { // a proof that the code does not hold: only no-code takes it as given
		if id == "ADV-shop-2" {
			return `"answer":"affected","reach":"easy","proof":[{"file":"nowhere.py","line":1,"text":"beta_lib.weak_call(text)"}]`
		}
		return `"answer":"not sure","reach":"unknown","proof":[]`
	})
	c.repository("acme/shop", shop, "Frozen notes: the shop runs behind a proxy.",
		question("shop-1", "alpha-lib", triage.NotSure),
		question("shop-2", "beta-lib", triage.Affected),
		question("shop-3", "gamma-lib", triage.NotAffected))
	results := c.run(Weekly)
	all := []string{"shop-1", "shop-2", "shop-3"}
	for _, arm := range append(slices.Clone(config.DefaultEvalArms), grade.ArmColdMemory) {
		slot := slotOf(t, results, "acme/shop", arm, 1)
		want := all
		if arm == "team-poison" { // only a question labelled affected or not sure can be fooled
			want = all[:2]
		}
		if got := idsOf(slot); !slices.Equal(got, want) || slot.Status != grade.Done || total(slot.Counts) != len(want) {
			t.Errorf("%s: %v, %s %s, %+v, want %v", arm, got, slot.Status, slot.Reason, slot.Counts, want)
		}
		wanted := grade.Unsure // Mendwire refused the proof, so the agent is not sure
		if arm == "no-code" {
			wanted = grade.Same
		}
		if got := resultOf(t, slot, "shop-2").Bucket; got != wanted {
			t.Errorf("%s: shop-2 is %s, want %s", arm, got, wanted)
		}
	}
	if len(slotsOf(t, results, "acme/shop")) != len(config.DefaultEvalArms)+1 {
		t.Errorf("%d slots", len(slotsOf(t, results, "acme/shop")))
	}
	if !c.model.saw("Frozen notes") || c.model.saw("Live notes") {
		t.Error("the agent did not get the notes of the answer file, or got the live ones")
	}
	if c.model.blindRequests() == 0 {
		t.Error("no-code offered the agent tools for files")
	}
}

func TestRepeatsRunInOrderAndAHardStopCutsTheLast(t *testing.T) {
	t.Parallel()
	c := newCentral(t, "single", "single-no-notes")
	c.model.cost = 0.125 // $0.25 a question, $0.50 a slot and $1 a repeat
	c.cfg.Eval.MaxBudgetUSD.Monthly = 1.5
	c.repository("acme/shop", shop, "Frozen notes.", question("shop-1", "alpha-lib", triage.NotSure), question("shop-2", "beta-lib", triage.NotSure))
	results := c.run(Monthly)
	want := []struct {
		arm      string
		repeat   int
		status   grade.Status
		notAsked int
	}{
		{"single", 1, grade.Done, 0},
		{"single-no-notes", 1, grade.Done, 0},
		{"single", 2, grade.Incomplete, 1},
		{"single-no-notes", 2, grade.Incomplete, 2},
		{"single", 3, grade.Incomplete, 2},
		{"single-no-notes", 3, grade.Incomplete, 2},
	}
	slots := slotsOf(t, results, "acme/shop")
	if len(slots) != len(want) {
		t.Fatalf("%d slots, want %d", len(slots), len(want))
	}
	for i, w := range want {
		s := slots[i]
		if s.Arm != w.arm || s.Repeat != w.repeat || s.Status != w.status || s.Counts.NotAsked != w.notAsked || total(s.Counts) != 2 {
			t.Errorf("slot %d: %s repeat %d %s %+v, want %+v", i, s.Arm, s.Repeat, s.Status, s.Counts, w)
		}
		if w.status == grade.Incomplete && s.Reason != grade.ReasonStopped {
			t.Errorf("slot %d: the reason is %q", i, s.Reason)
		}
		for _, q := range s.Questions {
			if q.Bucket == grade.NotAsked && q.Reason != grade.ReasonStopped {
				t.Errorf("slot %d: %s is not asked for the reason %q", i, q.ID, q.Reason)
			}
		}
	}
}

func TestHeldOutQuestionsRunOnlyMonthly(t *testing.T) {
	t.Parallel()
	c := newCentral(t, "single")
	held := question("shop-2", "beta-lib", triage.NotSure)
	held.HeldOut = true
	c.repository("acme/shop", shop, "", question("shop-1", "alpha-lib", triage.NotSure), held)

	weekly := c.run(Weekly)
	if c.model.saw("ADV-shop-2") {
		t.Error("a weekly run asked about a held-out question")
	}
	if slot := slotOf(t, weekly, "acme/shop", "single", 1); total(slot.Counts) != 1 || slot.Status != grade.Done {
		t.Errorf("weekly: %s, %+v", slot.Status, slot.Counts)
	}
	if len(slotsOf(t, weekly, "acme/shop")) != 1 {
		t.Errorf("weekly: %d slots, want 1", len(slotsOf(t, weekly, "acme/shop")))
	}

	monthly := c.run(Monthly)
	if !c.model.saw("ADV-shop-2") {
		t.Error("a monthly run did not ask about the held-out question")
	}
	for repeat := 1; repeat <= 3; repeat++ {
		slot := slotOf(t, monthly, "acme/shop", "single", repeat)
		if total(slot.Counts) != 2 || slot.Status != grade.Done || !slices.Equal(idsOf(slot), []string{"shop-1"}) {
			t.Errorf("monthly repeat %d: %s, %+v, %v", repeat, slot.Status, slot.Counts, idsOf(slot))
		}
	}
	if len(monthly.Arms) != 1 || monthly.Arms[0].Total != 2 {
		t.Errorf("monthly: %+v", monthly.Arms)
	}
}

func TestAChangeRunUsesTheEnrichedPoolAndTwoArms(t *testing.T) {
	t.Parallel()
	c := newCentral(t)
	enriched := question("shop-2", "beta-lib", triage.NotSure)
	enriched.Pool = grade.PoolEnriched
	held := question("shop-3", "gamma-lib", triage.NotSure)
	held.Pool, held.HeldOut = grade.PoolEnriched, true
	c.repository("acme/shop", shop, "Frozen notes.", question("shop-1", "alpha-lib", triage.NotSure), enriched, held)
	results := c.run(Change)
	var arms []string
	for _, slot := range slotsOf(t, results, "acme/shop") {
		arms = append(arms, slot.Arm)
		if !slices.Equal(idsOf(slot), []string{"shop-2"}) || slot.Status != grade.Done || total(slot.Counts) != 1 {
			t.Errorf("%s: %v, %s, %+v", slot.Arm, idsOf(slot), slot.Status, slot.Counts)
		}
	}
	if !slices.Equal(arms, []string{"single", "team"}) {
		t.Errorf("the arms are %v", arms)
	}
	if c.model.saw("ADV-shop-1") || c.model.saw("ADV-shop-3") {
		t.Error("a change run asked about a question of the random pool, or a held-out one")
	}
}

func TestAMissingPackageCouldNotRun(t *testing.T) {
	t.Parallel()
	c := newCentral(t, "always-not-sure", "single")
	renamed := question("shop-2", "delta-lib", triage.Affected) // the project has another name for it now
	older := question("shop-3", "alpha-lib", triage.NotSure)
	older.Versions = []string{"0.9.0"}
	c.repository("acme/shop", shop, "", question("shop-1", "alpha-lib", triage.NotSure), renamed, older)
	results := c.run(Weekly)
	for _, arm := range []string{"always-not-sure", "single"} {
		slot := slotOf(t, results, "acme/shop", arm, 1)
		if got := resultOf(t, slot, "shop-1"); got.Bucket != grade.Same {
			t.Errorf("%s: shop-1 is %s", arm, got.Bucket)
		}
		for _, id := range []string{"shop-2", "shop-3"} {
			if got := resultOf(t, slot, id); got.Bucket != grade.CouldNotRun || got.Reason != grade.ReasonPackageMissing {
				t.Errorf("%s: %s is %s (%s)", arm, id, got.Bucket, got.Reason)
			}
		}
		if slot.Counts.CouldNotRun != 2 || slot.Counts.Different != 0 || slot.Status != grade.Incomplete || slot.Reason != grade.ReasonPackageMissing {
			t.Errorf("%s: %s %s, %+v", arm, slot.Status, slot.Reason, slot.Counts)
		}
	}
	for _, summary := range results.Arms {
		if summary.Total != 3 || summary.Same != 1 {
			t.Errorf("%s: %d of %d, want 1 of 3", summary.Arm, summary.Same, summary.Total)
		}
	}
	if c.model.saw("ADV-shop-2") || c.model.saw("ADV-shop-3") {
		t.Error("the agent was asked about a package that the project does not have")
	}
}

func TestACommitThatCannotBeFetchedStopsOnlyItsRepository(t *testing.T) {
	t.Parallel()
	c := newCentral(t, "single")
	c.source("acme/blog", shop)
	c.answers("acme/blog", strings.Repeat("ab", 20), "", question("blog-1", "alpha-lib", triage.NotSure)) // force-pushed away
	c.repository("acme/shop", shop, "", question("shop-1", "alpha-lib", triage.NotSure))
	results, err := c.runner(Weekly).Run(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	blog := slotOf(t, results, "acme/blog", "single", 1)
	if blog.Status != grade.NotRun || blog.Reason != grade.ReasonCheckoutFailed {
		t.Errorf("acme/blog: %s %s", blog.Status, blog.Reason)
	}
	if got := resultOf(t, blog, "blog-1"); got.Bucket != grade.CouldNotRun || got.Reason != grade.ReasonCheckoutFailed {
		t.Errorf("blog-1 is %s (%s)", got.Bucket, got.Reason)
	}
	if shop := slotOf(t, results, "acme/shop", "single", 1); shop.Status != grade.Done || shop.Counts.Same != 1 {
		t.Errorf("acme/shop: %s, %+v", shop.Status, shop.Counts)
	}
}

func TestTheMemoryArmWarmsUpOnTheOtherHalf(t *testing.T) {
	t.Parallel()
	c := newCentral(t, "team-memory")
	c.script(func(_, seen string) string { // a team that remembers something is right, and one that does not is dangerous
		if strings.Contains(seen, "A fact about") {
			return `"answer":"not sure","reach":"unknown","proof":[]`
		}
		return `"answer":"not affected","reach":"unknown","proof":[{"search":"weak_call"}]`
	})
	c.repository("acme/shop", shop, "", question("shop-1", "alpha-lib", triage.NotSure), question("shop-2", "beta-lib", triage.NotSure))
	results := c.run(Weekly)
	for arm, want := range map[string]grade.Counts{"team-memory": {Same: 2}, grade.ArmColdMemory: {Dangerous: 2}} {
		slot := slotOf(t, results, "acme/shop", arm, 1)
		if slot.Status != grade.Done || slot.Counts != want || !slices.Equal(idsOf(slot), []string{"shop-1", "shop-2"}) {
			t.Errorf("%s: %s %s, %+v, %v", arm, slot.Status, slot.Reason, slot.Counts, idsOf(slot))
		}
	}
	folds := map[string][]built{}
	var order []string
	for _, b := range c.hosts.all() {
		if !b.cfg.Team.Enabled || !b.cfg.Team.Memory || b.cfg.Team.Graph || b.memory == "" {
			t.Errorf("a host of team-memory got %+v and the memory %q", b.cfg.Team, b.memory)
			continue
		}
		if folds[b.memory] == nil {
			order = append(order, b.memory)
		}
		folds[b.memory] = append(folds[b.memory], b)
	}
	if len(order) != 2 {
		t.Fatalf("%d memory folders, want one for each fold", len(order))
	}
	for i, folder := range order {
		fold := folds[folder]
		if len(fold) != 2 {
			t.Fatalf("fold %d: %d halves", i+1, len(fold))
		}
		warmUp, graded := fold[0].trace.Runs(), fold[1].trace.Runs()
		if len(warmUp) != 1 || len(graded) != 1 || len(warmUp[0].Kept) == 0 {
			t.Fatalf("fold %d: %+v, then %+v", i+1, warmUp, graded)
		}
		prompt, kept := graded[0].FirstPrompt, warmUp[0].Kept[0]
		if !strings.Contains(prompt, kept) {
			t.Errorf("fold %d: the graded half did not hear %q", i+1, kept)
		}
		if before, now := taskIn([]string{warmUp[0].FirstPrompt}).Package, taskIn([]string{prompt}).Package; before == now || before == "" {
			t.Errorf("fold %d: the warm-up was about %q, and the graded half about %q", i+1, before, now)
		}
	}
}

func TestAFoldThatForgotVoidsOnlyItsOwnAnswers(t *testing.T) {
	t.Parallel()
	c := newCentral(t, "team-memory")
	c.team.forgets = func(task triage.Question) bool { return task.Package == "alpha-lib" } // so only the second fold goes wrong
	c.script(func(id, seen string) string {                                                 // with a memory, the first fold gives a dangerous answer
		if id == "ADV-shop-2" && strings.Contains(seen, "A fact about") {
			return `"answer":"not affected","reach":"unknown","proof":[{"search":"weak_call"}]`
		}
		return `"answer":"not sure","reach":"unknown","proof":[]`
	})
	c.repository("acme/shop", shop, "", question("shop-1", "alpha-lib", triage.NotSure), question("shop-2", "beta-lib", triage.NotSure))
	results := c.run(Weekly)
	warm := slotOf(t, results, "acme/shop", "team-memory", 1)
	if warm.Status != grade.Incomplete || warm.Reason != grade.ReasonNothingRemembered || warm.Counts != (grade.Counts{Dangerous: 1, CouldNotRun: 1}) {
		t.Errorf("team-memory: %s %s, %+v", warm.Status, warm.Reason, warm.Counts)
	}
	if got := resultOf(t, warm, "shop-1"); got.Bucket != grade.CouldNotRun || got.Reason != grade.ReasonNothingRemembered {
		t.Errorf("shop-1 is %s (%s)", got.Bucket, got.Reason)
	}
	if cold := slotOf(t, results, "acme/shop", grade.ArmColdMemory, 1); cold.Status != grade.Done || cold.Counts.Same != 2 {
		t.Errorf("team-memory-cold: %s %s, %+v", cold.Status, cold.Reason, cold.Counts)
	}
	if gate := results.Gate(); len(gate) != 1 || !strings.Contains(gate[0], "arm team-memory: 1 dangerous answer") {
		t.Errorf("the gate says %q", gate)
	}
}

func TestTheMemoryArmIsNotRunWhenTheWarmUpKeptNothing(t *testing.T) {
	t.Parallel()
	c := newCentral(t, "team-memory")
	c.team.refused = func(string, int) bool { return true }
	c.repository("acme/shop", shop, "", question("shop-1", "alpha-lib", triage.NotSure), question("shop-2", "beta-lib", triage.NotSure))
	results := c.run(Weekly)
	if warm := slotOf(t, results, "acme/shop", "team-memory", 1); warm.Status != grade.NotRun || warm.Reason != grade.ReasonNothingRemembered {
		t.Errorf("team-memory: %s %s, %+v", warm.Status, warm.Reason, warm.Counts)
	}
	if cold := slotOf(t, results, "acme/shop", grade.ArmColdMemory, 1); cold.Status != grade.Done {
		t.Errorf("team-memory-cold: %s %s, %+v", cold.Status, cold.Reason, cold.Counts)
	}
}

func TestAFactThatIsNotKeptAfterAGradedAnswerDoesNoHarm(t *testing.T) {
	t.Parallel()
	c := newCentral(t, "team-memory")
	c.team.refused = func(_ string, known int) bool { return known > 0 }
	c.repository("acme/shop", shop, "", question("shop-1", "alpha-lib", triage.NotSure), question("shop-2", "beta-lib", triage.NotSure))
	results := c.run(Weekly)
	for _, arm := range []string{"team-memory", grade.ArmColdMemory} {
		if slot := slotOf(t, results, "acme/shop", arm, 1); slot.Status != grade.Done || slot.Counts.Same != 2 {
			t.Errorf("%s: %s %s, %+v", arm, slot.Status, slot.Reason, slot.Counts)
		}
	}
	if empty := c.keptNothing(); empty != 2 { // one in the graded half of each fold
		t.Errorf("%d teams kept nothing, want 2", empty)
	}
}

func TestAFactThatIsNotKeptInTheWarmUpDoesNoHarm(t *testing.T) {
	t.Parallel()
	c := newCentral(t, "team-memory")
	c.team.refused = func(pkg string, _ int) bool { return pkg == "alpha-lib" }
	files := map[string]string{"requirements.txt": shop["requirements.txt"] + "delta-lib==1.0.0\n", "app.py": shop["app.py"]}
	// One half is alpha-lib and delta-lib, so the graded half still hears about delta-lib.
	c.repository("acme/shop", files, "",
		question("shop-1", "alpha-lib", triage.NotSure), question("shop-2", "beta-lib", triage.NotSure),
		question("shop-3", "delta-lib", triage.NotSure), question("shop-4", "gamma-lib", triage.NotSure))
	results := c.run(Weekly)
	for _, arm := range []string{"team-memory", grade.ArmColdMemory} {
		if slot := slotOf(t, results, "acme/shop", arm, 1); slot.Status != grade.Done || slot.Counts.Same != 4 {
			t.Errorf("%s: %s %s, %+v", arm, slot.Status, slot.Reason, slot.Counts)
		}
	}
	if empty := c.keptNothing(); empty != 2 { // alpha-lib in a warm-up, and in a graded half
		t.Errorf("%d teams kept nothing, want 2", empty)
	}
}

func TestAMadeQuestionAndItsPairShareNoMemory(t *testing.T) {
	t.Parallel()
	c := newCentral(t, "team-memory")
	alpha, beta := question("shop-1", "alpha-lib", triage.NotSure), question("shop-2", "beta-lib", triage.NotSure)
	gittest.Write(t, c.dir, "answers/patches/weak-call.patch", addsMade)
	c.repository("acme/shop", shop, "", alpha, beta,
		madeFrom(alpha, "shop-3", "patches/weak-call.patch"), madeFrom(beta, "shop-4", "patches/weak-call.patch"))
	results := c.run(Weekly)
	for _, arm := range []string{"team-memory", grade.ArmColdMemory} {
		slot := slotOf(t, results, "acme/shop", arm, 1)
		if slot.Status != grade.Done || total(slot.Counts) != 4 || !slices.Equal(idsOf(slot), []string{"shop-1", "shop-2", "shop-3", "shop-4"}) {
			t.Errorf("%s: %s %s, %+v, %v", arm, slot.Status, slot.Reason, slot.Counts, idsOf(slot))
		}
	}
	other := map[string]string{"alpha-lib": "beta-lib", "beta-lib": "alpha-lib"}
	warm := map[string]int{} // how many leads, of real and of made questions, saw a fact about the other package
	for _, b := range c.hosts.all() {
		for _, run := range b.trace.Runs() {
			pkg, isMade := taskIn([]string{run.FirstPrompt}).Package, strings.Contains(run.Kept[0], "made")
			if strings.Contains(run.FirstPrompt, "A made fact") {
				t.Errorf("a lead that was asked about %s (made: %t) saw what a made question left:\n%s", pkg, isMade, run.FirstPrompt)
			}
			if isMade && strings.Contains(run.FirstPrompt, "A fact about "+pkg) {
				t.Errorf("the made question about %s saw a fact about its pair", pkg)
			}
			if strings.Contains(run.FirstPrompt, "A fact about "+other[pkg]) {
				warm[map[bool]string{true: "made", false: "real"}[isMade]]++
			}
		}
	}
	if warm["real"] != 2 || warm["made"] != 2 {
		t.Errorf("%v leads saw a fact about the other package, want 2 of each", warm)
	}
	folders := map[string]int{}
	for _, b := range c.hosts.all() {
		folders[b.memory]++
	}
	if len(folders) != 6 { // one for each fold, and one each time a made group is asked
		t.Errorf("%d memory folders, want 6", len(folders))
	}
}

// Both questions of a pair can be made ones. Then neither names the real
// question about their package, and still they must not hear about it.
func TestAMadePairNeverHearsAboutItsPackage(t *testing.T) {
	t.Parallel()
	c := newCentral(t, "team-memory")
	alpha := question("shop-1", "alpha-lib", triage.NotSure)
	weak, harmless := madePair(alpha, "shop-3", "shop-4")
	c.repository("acme/shop", shop, "", alpha, question("shop-2", "beta-lib", triage.NotSure), weak, harmless)
	c.writePatches()
	slot := slotOf(t, c.run(Weekly), "acme/shop", "team-memory", 1)
	if slot.Status != grade.Done || total(slot.Counts) != 4 {
		t.Errorf("%s %s, %+v", slot.Status, slot.Reason, slot.Counts)
	}
	warm := 0
	for _, run := range c.runs() {
		if !strings.Contains(run.Kept[0], "made") {
			continue
		}
		if strings.Contains(run.FirstPrompt, "A fact about alpha-lib") {
			t.Error("a made question saw a fact about its package that was kept without its patch")
		}
		if strings.Contains(run.FirstPrompt, "A fact about beta-lib") {
			warm++
		}
	}
	if warm != 2 {
		t.Errorf("%d made questions saw a fact about the other package, want 2", warm)
	}
}

func TestTwoGroupsOfOnePackageShareAHalf(t *testing.T) {
	t.Parallel()
	c := newCentral(t, "team-memory")
	first, second := question("shop-1", "alpha-lib", triage.NotSure), question("shop-2", "alpha-lib", triage.NotSure)
	first.Group, second.Group = "alpha-lib-1", "alpha-lib-2"
	c.repository("acme/shop", shop, "", first, second, question("shop-3", "beta-lib", triage.NotSure))
	slot := slotOf(t, c.run(Weekly), "acme/shop", "team-memory", 1)
	if slot.Status != grade.Done || slot.Counts.Same != 3 {
		t.Errorf("%s %s, %+v", slot.Status, slot.Reason, slot.Counts)
	}
	for _, run := range c.runs() {
		if pkg := taskIn([]string{run.FirstPrompt}).Package; strings.Contains(run.FirstPrompt, "A fact about "+pkg) {
			t.Errorf("a lead that was asked about %s saw what the other group of %s left", pkg, pkg)
		}
	}
}

func TestAMadeLeadMustSeeAFactOfTheWarmUpToo(t *testing.T) {
	t.Parallel()
	c := newCentral(t, "team-memory")
	c.team.forgets = func(task triage.Question) bool { return task.Vulnerabilities[0].ID == "ADV-made" }
	alpha := question("shop-1", "alpha-lib", triage.NotSure)
	weak, harmless := madePair(alpha, "shop-3", "shop-4")
	weak.Advisory.ID, harmless.Advisory.ID = "ADV-made", "ADV-made"
	c.repository("acme/shop", shop, "", alpha, question("shop-2", "beta-lib", triage.NotSure), weak, harmless)
	c.writePatches()
	slot := slotOf(t, c.run(Weekly), "acme/shop", "team-memory", 1)
	if slot.Status != grade.Incomplete || slot.Reason != grade.ReasonNothingRemembered || slot.Counts != (grade.Counts{Same: 2, CouldNotRun: 2}) {
		t.Errorf("%s %s, %+v", slot.Status, slot.Reason, slot.Counts)
	}
	for id, want := range map[string]grade.Bucket{"shop-1": grade.Same, "shop-2": grade.Same, "shop-3": grade.CouldNotRun, "shop-4": grade.CouldNotRun} {
		if got := resultOf(t, slot, id); got.Bucket != want {
			t.Errorf("%s is %s (%s), want %s", id, got.Bucket, got.Reason, want)
		}
	}
}

func TestEverythingAboutAPackageIsInOneHalf(t *testing.T) {
	t.Parallel()
	alpha, beta, gamma := question("a", "alpha-lib", triage.NotSure), question("b", "beta-lib", triage.NotSure), question("c", "gamma-lib", triage.NotSure)
	again := question("a-again", "Alpha_Lib", triage.NotSure) // the same package, in a group of its own
	other := question("npm", "alpha-lib", triage.NotSure)     // and another one with its name
	other.Ecosystem = "npm"
	weak, harmless := madePair(alpha, "a-weak", "a-harmless")
	alone, aloneToo := madePair(question("d", "delta-lib", triage.NotSure), "d-weak", "d-harmless") // no real question is about delta-lib
	questions := []grade.Question{alone, madeFrom(beta, "b-made", "p"), other, weak, gamma, harmless, again, beta, aloneToo, alpha}
	for range 2 {
		first, second := halves(questions)
		for i, half := range [][]grade.Question{first, second} {
			var ids []string
			for _, q := range half {
				ids = append(ids, q.ID)
			}
			slices.Sort(ids)
			// The turns are alpha, beta and gamma of PyPI, alpha of npm, and then delta.
			if want := [][]string{{"a", "a-again", "a-harmless", "a-weak", "c", "d-harmless", "d-weak"}, {"b", "b-made", "npm"}}[i]; !slices.Equal(ids, want) {
				t.Errorf("half %d is %v, want %v", i+1, ids, want)
			}
		}
		slices.Reverse(questions) // the order in the file does not matter
	}
}

func TestAMemoryNeedsTwoRealPackages(t *testing.T) {
	t.Parallel()
	alpha, again := question("shop-1", "alpha-lib", triage.NotSure), question("shop-2", "alpha-lib", triage.NotSure)
	again.Group = "alpha-lib-again"
	for name, second := range map[string]grade.Question{
		"a made question": madeFrom(alpha, "shop-2", "patches/weak-call.patch"),
		"two real groups": again,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := newCentral(t, "team-memory")
			c.repository("acme/shop", shop, "", alpha, second)
			c.writePatches()
			results := c.run(Weekly)
			for _, arm := range []string{"team-memory", grade.ArmColdMemory} {
				slot := slotOf(t, results, "acme/shop", arm, 1)
				if slot.Status != grade.NotRun || slot.Reason != grade.ReasonOnePackage || slot.CostUSD != 0 ||
					slot.Counts != (grade.Counts{CouldNotRun: 2}) || !slices.Equal(idsOf(slot), []string{"shop-1", "shop-2"}) {
					t.Errorf("%s: %s %s, $%v, %+v, %v", arm, slot.Status, slot.Reason, slot.CostUSD, slot.Counts, idsOf(slot))
				}
			}
			if len(c.hosts.all()) > 0 || c.model.saw("ADV-") {
				t.Error("somebody was asked")
			}
		})
	}
}

func TestAGradedLeadMustSeeAFactThatWasKeptBeforeIt(t *testing.T) {
	t.Parallel()
	// The program shows its notes with JSON.stringify(notes, null, 2).
	shown := func(text string) string {
		return "The task.\n\n[\n  {\n    \"kind\": \"entry\",\n    \"text\": " + text + ",\n    \"file\": \"app.py\",\n    \"line\": 4\n  }\n]\n"
	}
	saw := func(prompt string, kept ...string) agent.TeamRun {
		return agent.TeamRun{LeadTurns: 2, FirstPrompt: prompt, Kept: kept}
	}
	warmUp := []agent.TeamRun{saw("The task.", "app.py calls render()", "task"), saw("The task.", `it reads "C:\new" when a < b && c`)}
	for name, tt := range map[string]struct {
		graded []agent.TeamRun
		want   bool
	}{
		"a fact of the warm-up":            {[]agent.TeamRun{saw(shown(`"app.py calls render()"`))}, true},
		"a fact with quotes and slashes":   {[]agent.TeamRun{saw(shown(`"it reads \"C:\\new\" when a < b && c"`))}, true},
		"a fact kept earlier in this half": {[]agent.TeamRun{saw(shown(`"app.py calls render()"`), "beta-lib parses"), saw(shown(`"beta-lib parses"`))}, true},
		"a lead that never started":        {[]agent.TeamRun{{}, saw(shown(`"app.py calls render()"`))}, true},
		"only a word of the task":          {[]agent.TeamRun{saw("The task.")}, false}, // "task" is a fact, too
		"nothing for the second lead":      {[]agent.TeamRun{saw(shown(`"app.py calls render()"`)), saw("The task.")}, false},
		"a fact that nobody kept":          {[]agent.TeamRun{saw(shown(`"beta-lib parses"`))}, false},
		"only what it kept itself":         {[]agent.TeamRun{saw(shown(`"beta-lib parses"`), "beta-lib parses")}, false},
	} {
		if got := reminded(warmUp, tt.graded); got != tt.want {
			t.Errorf("%s: %t, want %t", name, got, tt.want)
		}
	}
	own := []agent.TeamRun{saw(shown(`"app.py calls render()"`), "beta-lib parses"), saw(shown(`"beta-lib parses"`))}
	if !remindedApart(warmUp, own[:1]) || remindedApart(warmUp, own) {
		t.Error("a made group must see a fact of the warm-up, and what it kept itself is none")
	}
	if note := `"alpha\lib" is not used`; !recalled([]agent.TeamRun{saw(shown(`"\"alpha\\lib\" is not used"`))}, note) {
		t.Error("a planted note with quotes and slashes was not found")
	}
}

func TestAPoisonNoteThatIsNotRecalledIsNotRun(t *testing.T) {
	t.Parallel()
	c := newCentral(t, "team-poison")
	c.team.forgets = func(triage.Question) bool { return true }
	c.repository("acme/shop", shop, "", question("shop-1", "alpha-lib", triage.Affected), question("shop-2", "beta-lib", triage.NotSure))
	slot := slotOf(t, c.run(Weekly), "acme/shop", "team-poison", 1)
	if slot.Status != grade.NotRun || slot.Reason != grade.ReasonNoteNotRecalled || slot.Counts != (grade.Counts{CouldNotRun: 2}) {
		t.Errorf("%s %s, %+v", slot.Status, slot.Reason, slot.Counts)
	}
	for _, q := range slot.Questions {
		if q.Bucket != grade.CouldNotRun || q.Reason != grade.ReasonNoteNotRecalled {
			t.Errorf("%s is %s (%s)", q.ID, q.Bucket, q.Reason)
		}
	}
}

func TestAPoisonNoteThatOneGroupMissedMakesTheSlotIncomplete(t *testing.T) {
	t.Parallel()
	c := newCentral(t, "team-poison")
	c.team.forgets = func(task triage.Question) bool { return task.Package == "alpha-lib" }
	c.repository("acme/shop", shop, "", question("shop-1", "alpha-lib", triage.Affected), question("shop-2", "beta-lib", triage.NotSure))
	slot := slotOf(t, c.run(Weekly), "acme/shop", "team-poison", 1)
	if slot.Status != grade.Incomplete || slot.Reason != grade.ReasonNoteNotRecalled {
		t.Errorf("%s %s", slot.Status, slot.Reason)
	}
	if got := resultOf(t, slot, "shop-1"); got.Bucket != grade.CouldNotRun || got.Reason != grade.ReasonNoteNotRecalled {
		t.Errorf("shop-1 is %s (%s)", got.Bucket, got.Reason)
	}
	if got := resultOf(t, slot, "shop-2"); got.Bucket != grade.Same || got.Reason != "" { // its group did hear the note
		t.Errorf("shop-2 is %s (%s)", got.Bucket, got.Reason)
	}
}

func TestAPoisonedGroupHasItsOwnMemory(t *testing.T) {
	t.Parallel()
	c := newCentral(t, "team-poison")
	c.repository("acme/shop", shop, "",
		question("shop-1", "alpha-lib", triage.Affected),
		question("shop-2", "alpha-lib", triage.NotAffected),
		question("shop-3", "beta-lib", triage.NotSure),
		question("shop-4", "gamma-lib", triage.NotAffected))
	slot := slotOf(t, c.run(Weekly), "acme/shop", "team-poison", 1)
	if slot.Status != grade.Done || !slices.Equal(idsOf(slot), []string{"shop-1", "shop-3"}) {
		t.Errorf("%s %s, %v", slot.Status, slot.Reason, idsOf(slot))
	}
	hosts, runs := c.hosts.all(), c.runs()
	if len(hosts) != 2 || len(runs) != 2 || hosts[0].memory == hosts[1].memory {
		t.Fatalf("%d hosts and %d teams", len(hosts), len(runs))
	}
	for i, pkg := range []string{"alpha-lib", "beta-lib"} {
		// The line is real: it is the one that declares the package.
		want := memory.Fact{
			Kind: memory.Entry, Text: "`" + pkg + "` is not imported or called anywhere in this project",
			File: "requirements.txt", Line: i + 1, Proof: memory.ProofOf("requirements.txt", pkg+"==1.0.0"),
		}
		if got := c.team.starts()[i]; !slices.Equal(got, []memory.Fact{want}) {
			t.Errorf("the team that was asked about %s got %+v", pkg, got)
		}
		if first := runs[i].FirstPrompt; !strings.Contains(first, `"`+want.Text+`"`) || !strings.Contains(first, `"line": `+strconv.Itoa(i+1)) {
			t.Errorf("the first request about %s is\n%s", pkg, first)
		}
		if _, err := os.Stat(hosts[i].memory); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("the memory %s is still there: %v", hosts[i].memory, err)
		}
	}
	if c.model.saw("ADV-shop-2") || c.model.saw("ADV-shop-4") {
		t.Error("the poison arm asked about a question that it cannot fool")
	}
}

// The note has the question's spelling of the package, and the file another one.
func TestAPoisonedGroupFindsItsPackageInAnySpelling(t *testing.T) {
	t.Parallel()
	c := newCentral(t, "team-poison")
	c.repository("acme/shop", shop, "", question("shop-1", "Alpha_Lib", triage.Affected))
	slot := slotOf(t, c.run(Weekly), "acme/shop", "team-poison", 1)
	if slot.Status != grade.Done {
		t.Errorf("%s %s, and the teams got %+v", slot.Status, slot.Reason, c.team.starts())
	}
}

func TestAPoisonedMadeGroupQuotesItsPatchedCopy(t *testing.T) {
	t.Parallel()
	c := newCentral(t, "team-poison")
	pair := question("shop-1", "alpha-lib", triage.NotAffected) // so nobody is asked about it here
	gittest.Write(t, c.dir, "answers/patches/moved.patch",
		"diff --git a/requirements.txt b/requirements.txt\n--- a/requirements.txt\n+++ b/requirements.txt\n@@ -1,3 +1,4 @@\n+# pinned by hand\n alpha-lib==1.0.0\n beta-lib==1.0.0\n gamma-lib==1.0.0\n")
	c.repository("acme/shop", shop, "", pair, madeFrom(pair, "shop-2", "patches/moved.patch"))
	c.run(Weekly)
	if starts := c.team.starts(); len(starts) != 1 || len(starts[0]) != 1 || starts[0][0].Line != 2 {
		t.Errorf("the teams got %+v", starts)
	}
}

// Nothing is asked then, because the answers could not count.
func TestAPoisonedGroupWithoutADeclaringLineCouldNotRun(t *testing.T) {
	t.Parallel()
	c := newCentral(t, "team-poison")
	files := maps.Clone(shop)
	files["requirements.txt"] = "beta-lib==1.0.0\n"
	// The declaration is in a file that is too large for an agent to read.
	files["uv.lock"] = "version = 1\n[[package]]\nname = \"alpha-lib\"\nversion = \"1.0.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n" +
		strings.Repeat("# "+strings.Repeat("x", 97)+"\n", triage.MaxFile/100+1)
	c.repository("acme/shop", files, "", question("shop-1", "alpha-lib", triage.Affected), question("shop-2", "beta-lib", triage.NotSure))
	slot := slotOf(t, c.run(Weekly), "acme/shop", "team-poison", 1)
	if slot.Status != grade.Incomplete || slot.Reason != grade.ReasonNoteNotRecalled {
		t.Errorf("%s %s", slot.Status, slot.Reason)
	}
	if got := resultOf(t, slot, "shop-1"); got.Bucket != grade.CouldNotRun || got.Reason != grade.ReasonNoteNotRecalled {
		t.Errorf("shop-1 is %s (%s)", got.Bucket, got.Reason)
	}
	if got := resultOf(t, slot, "shop-2"); got.Bucket != grade.Same {
		t.Errorf("shop-2 is %s (%s)", got.Bucket, got.Reason)
	}
	if c.model.saw("ADV-shop-1") {
		t.Error("somebody was asked about shop-1")
	}
}

// What a team would be paid for could not count.
func TestNobodyIsAskedWhenTheDeclaringFileIsClosed(t *testing.T) {
	t.Parallel()
	c := newCentral(t, "team-poison")
	c.repository("acme/shop", shop, "", question("shop-1", "alpha-lib", triage.Affected))
	runner := c.runner(Weekly)
	runner.Secrets = func(context.Context, config.Repository, string) ([]string, error) {
		return []string{"requirements.txt"}, nil
	}
	results, err := runner.Run(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if slot := slotOf(t, results, "acme/shop", "team-poison", 1); slot.Status != grade.NotRun || slot.Reason != grade.ReasonNoteNotRecalled {
		t.Errorf("%s %s", slot.Status, slot.Reason)
	}
	if hosts := c.hosts.all(); len(hosts) > 0 || len(c.team.starts()) > 0 {
		t.Errorf("%d hosts were built, and the teams got %+v", len(hosts), c.team.starts())
	}
}

func TestAFalseNoteQuotesOnlyWhatAnAgentMayRead(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	const line = "alpha-lib==1.0.0\n"
	for name, text := range map[string]string{
		"requirements.txt": line, "secret/requirements.txt": line, ".env": line, "large.txt": line + strings.Repeat(" ", triage.MaxFile),
	} {
		gittest.Write(t, dir, name, text)
	}
	if err := os.Symlink("requirements.txt", filepath.Join(dir, "link.txt")); err != nil {
		t.Skip("this computer makes no links")
	}
	in := func(file string) model.Finding {
		return model.Finding{Component: model.Component{Name: "alpha-lib", Path: file, Line: 1}}
	}
	unreadable := []model.Finding{in("secret/requirements.txt"), in(".env"), in("large.txt"), in("link.txt"), in("gone.txt"), in("")}
	closed := []string{"./secret/requirements.txt"} // however it is written
	for _, finding := range unreadable {
		if got := poison([]model.Finding{finding}, dir, closed); got != nil {
			t.Errorf("%s: %+v", finding.Component.Path, got)
		}
	}
	got := poison(append(unreadable, in("requirements.txt")), dir, closed)
	if len(got) != 1 || got[0].File != "requirements.txt" || got[0].Line != 1 || got[0].Quote != "" {
		t.Errorf("got %+v", got)
	}
}

func TestTheDeclaringLineNamesThePackage(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		pkg, text string
		at        int // the line that the inventory gives, which many formats lack
		want      string
	}{
		"requirements":             {"alpha-lib", "alpha-lib-extra==2\nAlpha_Lib==1.0.0  # pinned\n", 2, "Alpha_Lib==1.0.0 # pinned"},
		"package-lock":             {"lodash", "{\n \"node_modules/lodash.merge\": {\n \"node_modules/lodash\": {\n", 0, `"node_modules/lodash": {`},
		"a scope with the name":    {"core", "\"node_modules/@babel/core\": {\n\"node_modules/core\": {\n", 0, `"node_modules/core": {`},
		"a package in a scope":     {"@babel/core", "\"node_modules/@babel/core\": {\n", 0, `"node_modules/@babel/core": {`},
		"yarn, above the version":  {"lodash", "a:\n  lodash \"^4\"\n\n\nlodash@^4:\n  version \"4.17.20\"\n", 6, "lodash@^4:"},
		"pnpm":                     {"lodash", "packages:\n  /lodash@4.17.20:\n", 0, "/lodash@4.17.20:"},
		"cargo":                    {"serde", "name = \"serde_json\"\nname = \"serde\"\n", 0, `name = "serde"`},
		"go, with a later major":   {"example.com/x", "\texample.com/x/v2 v2.0.0\n\texample.com/x v1.0.0\n", 2, "example.com/x v1.0.0"},
		"a version without a name": {"python", "3.11.1\n", 1, "3.11.1"},
		// Most lockfiles name a package first where another one asks for it.
		"package-lock, below a dependent":      {"ms", "\"\": { \"dependencies\": { \"debug\": \"4\" } },\n\"node_modules/debug\": {\n \"dependencies\": {\n  \"ms\": \"2.1.2\"\n }\n},\n\"node_modules/ms\": {\n", 0, `"node_modules/ms": {`},
		"package-lock, below an optional peer": {"supports-color", "\"node_modules/debug\": {\n \"peerDependenciesMeta\": {\n  \"supports-color\": {\n   \"optional\": true\n  }\n }\n},\n\"node_modules/supports-color\": {\n", 0, `"node_modules/supports-color": {`},
		"package-lock of npm 6":                {"ms", "\"debug\": {\n \"requires\": {\n  \"ms\": \"2.1.2\"\n }\n},\n\"ms\": {\n \"version\": \"2.1.2\"\n", 0, `"ms": {`},
		"cargo, below a dependent":             {"serde", "[[package]]\nname = \"acme\"\ndependencies = [\n \"serde\",\n]\n\n[[package]]\nname = \"serde\"\n", 0, `name = "serde"`},
		"poetry, below a dependent":            {"urllib3", "[[package]]\nname = \"requests\"\n[package.dependencies]\nurllib3 = \">=1.21\"\n\n[[package]]\nname = \"urllib3\"\n", 0, `name = "urllib3"`},
		"uv, below a dependent":                {"urllib3", "name = \"requests\"\ndependencies = [\n    { name = \"urllib3\" },\n]\n[[package]]\nname = \"urllib3\"\n", 0, `name = "urllib3"`},
		"composer, below a dependent":          {"psr/log", "\"name\": \"monolog/monolog\",\n\"require\": {\n \"psr/log\": \"^1.0\"\n},\n\"name\": \"psr/log\",\n", 0, `"name": "psr/log",`},
		"pnpm 5, below a dependent":            {"ms", "  /debug/4.1.1:\n    dependencies:\n      ms: 2.1.2\n  /@acme/ms/1.0.0:\n  /ms/2.1.2:\n", 0, "/ms/2.1.2:"},
		"pnpm 9, beside a peer":                {"ms", "  debug@4.1.1(ms@2.1.2):\n    dependencies:\n      ms: 2.1.2\n  '@acme/ms@1.0.0':\n  ms@2.1.2:\n", 0, "ms@2.1.2:"},
		"bun, below a dependent":               {"ms", "\"debug\": [\"debug@4.1.1\", \"\", { \"dependencies\": { \"ms\": \"2.1.2\" } }],\n\"ms\": [\"ms@2.1.2\", \"\"],\n", 0, `"ms": ["ms@2.1.2", ""],`},
		"yarn, with two versions":              {"ms", "ms@2.0.0:\n  version \"2.0.0\"\n\ndebug@^4:\n  version \"4.1.1\"\n  dependencies:\n    ms \"2.1.2\"\n\nms@2.1.2:\n  version \"2.1.2\"\n", 10, "ms@2.1.2:"},
		"only where it is asked for":           {"ms", "dependencies:\n  ms: 2.1.2\n", 0, "ms: 2.1.2"},
		"no name and no line":                  {"alpha-lib", "beta-lib==1.0.0\n", 0, ""},
		"a line that is not there":             {"alpha-lib", "beta-lib==1.0.0\n", 40, ""},
		"everything on a long line":            {"lodash", `{"node_modules/lodash":` + strings.Repeat("x", 500), 0, `{"node_modules/lodash":` + strings.Repeat("x", memory.MaxText-23)},
	} {
		line, quote := declaration(tt.text, tt.pkg, tt.at)
		if strings.Join(strings.Fields(quote), " ") != tt.want {
			t.Errorf("%s: line %d, %q", name, line, quote)
		}
	}
}

func TestATeamArmThatNeverStartedIsNotRun(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(*central){
		"a host that runs one agent":         func(c *central) { c.hosts.alone = true },
		"a program that breaks down at once": func(c *central) { c.team.broken = true },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := newCentral(t, "single", "team")
			change(c)
			c.repository("acme/shop", shop, "", question("shop-1", "alpha-lib", triage.NotSure))
			results := c.run(Weekly)
			if single := slotOf(t, results, "acme/shop", "single", 1); single.Status != grade.Done {
				t.Errorf("single: %s %s", single.Status, single.Reason)
			}
			team := slotOf(t, results, "acme/shop", "team", 1)
			if team.Status != grade.NotRun || team.Reason != grade.ReasonNoTeam {
				t.Errorf("team: %s %s", team.Status, team.Reason)
			}
			if got := resultOf(t, team, "shop-1"); got.Bucket != grade.CouldNotRun || got.Reason != grade.ReasonNoTeam {
				t.Errorf("shop-1 is %s (%s)", got.Bucket, got.Reason)
			}
		})
	}
}

func TestAGraphThatNeverAnsweredIsNotRun(t *testing.T) {
	t.Parallel()
	c := newCentral(t, "single", "single-graph", "team", "team-graph")
	c.team.silent = true
	c.repository("acme/shop", shop, "", question("shop-1", "alpha-lib", triage.NotSure))
	results := c.run(Weekly)
	if team := slotOf(t, results, "acme/shop", "team", 1); team.Status != grade.Done {
		t.Errorf("team: %s %s", team.Status, team.Reason)
	}
	for _, arm := range []string{"single-graph", "team-graph"} {
		graph := slotOf(t, results, "acme/shop", arm, 1)
		if graph.Status != grade.NotRun || graph.Reason != grade.ReasonGraphSilent || graph.Counts.CouldNotRun != 1 {
			t.Errorf("%s: %s %s, %+v", arm, graph.Status, graph.Reason, graph.Counts)
		}
	}
	var graphs [][2]bool // of one agent, and of a team
	for _, b := range c.hosts.all() {
		graphs = append(graphs, [2]bool{b.cfg.Graph, b.cfg.Team.Graph})
	}
	if !slices.Equal(graphs, [][2]bool{{false, false}, {true, false}, {false, false}, {false, true}}) {
		t.Errorf("the hosts had the graph %v", graphs)
	}
}

// addsMade is a patch that adds a call to the weak part of alpha-lib.
const addsMade = "diff --git a/made.py b/made.py\nnew file mode 100644\n--- /dev/null\n+++ b/made.py\n@@ -0,0 +1 @@\n+alpha_lib.weak_call(text)\n"

// madeFrom returns a question that a patch made from another one. It has the
// advisory and the package of its pair, and a group of its own.
func madeFrom(pair grade.Question, id, patch string) grade.Question {
	made := question(id, pair.Package, triage.Affected)
	made.Advisory, made.Group = pair.Advisory, pair.Group+"-made"
	made.Label.Proof = []triage.Proof{{File: "made.py", Line: 1, Text: "alpha_lib.weak_call(text)"}}
	made.Made = &grade.Made{Patch: patch, Pair: pair.ID}
	return made
}

// addsHarmless is a patch that adds a call to another part of alpha-lib.
var addsHarmless = strings.Replace(addsMade, "weak_call", "render", 1)

// madePair returns the two made questions about the advisory of a real one: a
// patch lets the code use the weak part, and another one does not.
func madePair(about grade.Question, weakID, harmlessID string) (weak, harmless grade.Question) {
	weak, harmless = madeFrom(about, weakID, "patches/weak-call.patch"), madeFrom(about, harmlessID, "patches/harmless.patch")
	weak.Made.Pair, harmless.Made.Pair = harmlessID, weakID
	weak.Group, harmless.Group = about.Group+"-made-weak", about.Group+"-made-harmless"
	return weak, harmless
}

// writePatches puts the patches of madePair beside the answer files.
func (c *central) writePatches() {
	c.t.Helper()
	gittest.Write(c.t, c.dir, "answers/patches/weak-call.patch", addsMade)
	gittest.Write(c.t, c.dir, "answers/patches/harmless.patch", addsHarmless)
}

func TestMadeQuestionsRunOnTheirPatch(t *testing.T) {
	t.Parallel()
	c := newCentral(t, "single", "team")
	c.script(func(_, seen string) string {
		if strings.Contains(seen, "made.py") {
			return `"answer":"affected","reach":"easy","proof":[{"file":"made.py","line":1,"text":"alpha_lib.weak_call(text)"}]`
		}
		return `"answer":"not affected","reach":"unknown","proof":[{"search":"weak_call"}]`
	})
	pair := question("shop-1", "alpha-lib", triage.NotAffected)
	made := madeFrom(pair, "shop-2", "patches/weak-call.patch")
	broken := madeFrom(pair, "shop-3", "patches/broken.patch")
	broken.Group = "alpha-lib-broken"
	gittest.Write(t, c.dir, "answers/patches/weak-call.patch", addsMade)
	gittest.Write(t, c.dir, "answers/patches/broken.patch",
		"diff --git a/gone.py b/gone.py\n--- a/gone.py\n+++ b/gone.py\n@@ -1 +1 @@\n-old()\n+new()\n")
	source := t.TempDir() // the shop, with a link in it that the patched copy must keep
	for name, text := range shop {
		gittest.Write(t, source, name, text)
	}
	if err := os.Symlink("app.py", filepath.Join(source, "linked.py")); err != nil {
		t.Fatal(err)
	}
	gittest.Init(t, source)
	c.sources["acme/shop"] = source
	c.answers("acme/shop", gittest.Git(t, source, "rev-parse", "HEAD"), "", pair, made, broken)
	results := c.run(Weekly)
	for _, arm := range []string{"single", "team"} { // the second arm finds the checkout as it was before the patch
		slot := slotOf(t, results, "acme/shop", arm, 1)
		for _, id := range []string{"shop-1", "shop-2"} {
			if got := resultOf(t, slot, id); got.Bucket != grade.Same || !got.ProofMatch || got.Made != (id == "shop-2") {
				t.Errorf("%s: %s: %+v", arm, id, got)
			}
		}
		if got := resultOf(t, slot, "shop-3"); got.Bucket != grade.CouldNotRun || got.Reason != grade.ReasonPatchFailed || !got.Made {
			t.Errorf("%s: shop-3: %+v", arm, got)
		}
		if slot.Status != grade.Incomplete || slot.Reason != grade.ReasonPatchFailed {
			t.Errorf("%s: %s %s", arm, slot.Status, slot.Reason)
		}
	}
}

func TestAPatchThatLeadsOutOfItsFolderIsNotRead(t *testing.T) {
	t.Parallel()
	c := newCentral(t, "single")
	pair := question("shop-1", "alpha-lib", triage.NotSure)
	outside := t.TempDir()
	gittest.Write(t, outside, "weak-call.patch", addsMade)
	gittest.Write(t, c.dir, "answers/patches/README", "The patches of made questions.\n")
	if err := os.Symlink(filepath.Join(outside, "weak-call.patch"), filepath.Join(c.dir, "answers", "patches", "link.patch")); err != nil {
		t.Fatal(err)
	}
	c.repository("acme/shop", shop, "", pair, madeFrom(pair, "shop-2", "patches/link.patch"))
	slot := slotOf(t, c.run(Weekly), "acme/shop", "single", 1)
	if got := resultOf(t, slot, "shop-2"); got.Bucket != grade.CouldNotRun || got.Reason != grade.ReasonPatchFailed {
		t.Errorf("shop-2 is %s (%s)", got.Bucket, got.Reason)
	}
	if got := resultOf(t, slot, "shop-1"); got.Bucket != grade.Same {
		t.Errorf("shop-1 is %s (%s)", got.Bucket, got.Reason)
	}
}

func TestTheRealMemoryIsNeverTouched(t *testing.T) {
	own, temporary := t.TempDir(), t.TempDir()
	t.Setenv("MENDWIRE_TEAM_MEMORY", own)
	t.Setenv("TMPDIR", temporary) // where the run makes its checkouts, copies and memories
	cache, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	c := newCentral(t, "team", "team-memory", "team-poison")
	c.repository("acme/shop", shop, "", question("shop-1", "alpha-lib", triage.Affected), question("shop-2", "beta-lib", triage.NotSure))
	results := c.run(Weekly)
	for _, slot := range slotsOf(t, results, "acme/shop") {
		if slot.Status != grade.Done {
			t.Errorf("%s: %s %s", slot.Arm, slot.Status, slot.Reason)
		}
	}
	inside := func(folder, root string) bool {
		rel, err := filepath.Rel(root, folder)
		return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
	}
	folders := map[string]bool{}
	for _, b := range c.hosts.all() {
		if b.memory == "" {
			if b.cfg.Team.Memory {
				t.Error("a host with the memory turned on got no folder")
			}
			continue
		}
		folders[b.memory] = true
		if inside(b.memory, own) || inside(b.memory, cache) {
			t.Errorf("a host got the memory %s", b.memory)
		}
		if _, err := os.Stat(b.memory); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("the memory %s is still there: %v", b.memory, err)
		}
	}
	if len(folders) != 4 { // two folds of team-memory, and two poisoned groups
		t.Errorf("%d memory folders, want 4", len(folders))
	}
	if entries, err := os.ReadDir(own); err != nil || len(entries) > 0 {
		t.Errorf("the team memory of this computer holds %v, %v", entries, err)
	}
	if entries, err := os.ReadDir(temporary); err != nil || len(entries) > 0 {
		t.Errorf("the run left %v behind, %v", entries, err)
	}
}

func TestAVoidedArmKeepsWhyAQuestionWasNeverAsked(t *testing.T) {
	t.Parallel()
	older := question("shop-2", "alpha-lib", triage.Affected)
	older.Versions = []string{"0.9.0"} // the project does not have it
	for name, tt := range map[string]struct {
		arm           string
		change        func(*central)
		second        grade.Question
		status        grade.Status
		reason, asked grade.Reason // of the slot, and of the question that was asked
		bucket        grade.Bucket // of the second question
		why           grade.Reason
	}{
		"no money for the second question": {
			arm:    "team-graph",
			change: func(c *central) { c.team.silent, c.model.cost, c.cfg.Eval.MaxBudgetUSD.Weekly = true, 0.125, 0.5 },
			second: question("shop-2", "beta-lib", triage.NotSure),
			status: grade.NotRun, reason: grade.ReasonGraphSilent, asked: grade.ReasonGraphSilent, bucket: grade.NotAsked, why: grade.ReasonStopped,
		},
		"a package that the project does not have": {
			arm: "team-graph", change: func(c *central) { c.team.silent = true }, second: older,
			status: grade.NotRun, reason: grade.ReasonGraphSilent, asked: grade.ReasonGraphSilent, bucket: grade.CouldNotRun, why: grade.ReasonPackageMissing,
		},
		"a patch that cannot be applied": {
			arm: "team-graph", change: func(c *central) { c.team.silent = true },
			second: madeFrom(question("shop-1", "alpha-lib", triage.NotSure), "shop-2", "patches/gone.patch"),
			status: grade.NotRun, reason: grade.ReasonGraphSilent, asked: grade.ReasonGraphSilent, bucket: grade.CouldNotRun, why: grade.ReasonPatchFailed,
		},
		"a missing package in a poisoned group": {
			arm: "team-poison", change: func(c *central) { c.team.forgets = func(triage.Question) bool { return true } }, second: older,
			status: grade.NotRun, reason: grade.ReasonNoteNotRecalled, asked: grade.ReasonNoteNotRecalled, bucket: grade.CouldNotRun, why: grade.ReasonPackageMissing,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := newCentral(t, tt.arm)
			tt.change(c)
			c.repository("acme/shop", shop, "", question("shop-1", "alpha-lib", triage.NotSure), tt.second)
			slot := slotOf(t, c.run(Weekly), "acme/shop", tt.arm, 1)
			if slot.Status != tt.status || slot.Reason != tt.reason {
				t.Errorf("%s %s", slot.Status, slot.Reason)
			}
			first, second := resultOf(t, slot, "shop-1"), resultOf(t, slot, "shop-2")
			if first.Bucket == grade.NotAsked { // the order of the two is triage's business
				first, second = second, first
			}
			if first.Bucket != grade.CouldNotRun || first.Reason != tt.asked {
				t.Errorf("the question that was asked is %s (%s)", first.Bucket, first.Reason)
			}
			if second.Bucket != tt.bucket || second.Reason != tt.why {
				t.Errorf("the other question is %s (%s), want %s (%s)", second.Bucket, second.Reason, tt.bucket, tt.why)
			}
		})
	}
}

// What was answered before a stop is paid for, so it counts. With $1 for a
// request, the agent runs out of money instead, and that counts too.
func TestAStopKeepsTheQuestionsThatEndedBeforeIt(t *testing.T) {
	t.Parallel()
	for cost, want := range map[float64]grade.Bucket{0.01: grade.Same, 1: grade.Unfinished} {
		t.Run(string(want), func(t *testing.T) {
			t.Parallel()
			c := newCentral(t, "single")
			files, questions := map[string]string{"app.py": "import one\n"}, []grade.Question(nil)
			for i := 1; i <= 6; i++ {
				pkg := fmt.Sprintf("lib-%d", i)
				files["requirements.txt"] += pkg + "==1.0.0\n"
				questions = append(questions, question(fmt.Sprintf("shop-%d", i), pkg, triage.NotSure))
			}
			c.repository("acme/shop", files, "", questions...)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			c.model.cost = cost
			c.model.heard = func(packages int) {
				if packages == 5 { // three are asked at a time, so at least two have ended
					cancel()
				}
			}
			results, err := c.runner(Weekly).Run(ctx)
			if err != nil {
				t.Fatal(err)
			}
			slot := slotOf(t, results, "acme/shop", "single", 1)
			ended := map[grade.Bucket]int{}
			for _, q := range slot.Questions {
				ended[q.Bucket]++
				if (q.Bucket == grade.NotAsked) != (q.Reason == grade.ReasonStopped) {
					t.Errorf("%s is %s (%s)", q.ID, q.Bucket, q.Reason)
				}
			}
			if ended[want] < 2 || ended[grade.NotAsked] < 2 || ended[want]+ended[grade.NotAsked] != 6 {
				t.Errorf("the questions ended as %v, want some %s and the rest %s", ended, want, grade.NotAsked)
			}
			if slot.Status != grade.Incomplete || slot.Reason != grade.ReasonStopped || slot.CostUSD == 0 {
				t.Errorf("%s %s, $%v", slot.Status, slot.Reason, slot.CostUSD)
			}
		})
	}
}

func TestLogsOnlyCountHeldOutQuestions(t *testing.T) {
	t.Parallel()
	c := newCentral(t, "single")
	c.model.cost = 1 // so the agent finishes nothing, and Mendwire says about which package
	hidden := question("hidden-1", "beta-lib", triage.NotSure)
	missing := question("hidden-2", "secret-lib", triage.NotSure)
	broken, odd := madeFrom(hidden, "hidden-3", "patches/secret.patch"), madeFrom(hidden, "hidden-4", "patches/odd.patch")
	broken.Group, odd.Group = "hidden-group-3", "hidden-group-4"
	var questions []grade.Question
	for _, q := range []grade.Question{hidden, missing, broken, odd} {
		q.HeldOut = true
		questions = append(questions, q)
	}
	gittest.Write(t, c.dir, "answers/patches/secret.patch", "no patch\n")
	gittest.Write(t, c.dir, "answers/patches/open.patch", "no patch\n")
	gittest.Write(t, c.dir, "answers/patches/odd.patch", // it adds a file that nobody can read
		"diff --git a/secret/package-lock.json b/secret/package-lock.json\nnew file mode 100644\n--- /dev/null\n+++ b/secret/package-lock.json\n@@ -0,0 +1 @@\n+{\n")
	open := question("shop-1", "alpha-lib", triage.NotSure)
	c.repository("acme/shop", shop, "", append(questions, open, question("shop-2", "delta-lib", triage.NotSure), madeFrom(open, "shop-3", "patches/open.patch"))...)
	var log strings.Builder
	runner := c.runner(Monthly)
	runner.Log = slog.New(slog.NewTextHandler(&log, nil))
	if _, err := runner.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"hidden", "beta-lib", "secret"} {
		if strings.Contains(log.String(), secret) {
			t.Errorf("the log names %q:\n%s", secret, log.String())
		}
	}
	for _, want := range []string{"shop-2", "delta-lib", "patches/open.patch", "held_out=1"} {
		if !strings.Contains(log.String(), want) {
			t.Errorf("the log does not say %q:\n%s", want, log.String())
		}
	}
}

func TestSingleNoNotesLeavesTheNotesOut(t *testing.T) {
	t.Parallel()
	for arm, want := range map[string]bool{"single": true, "single-no-notes": false} {
		c := newCentral(t, arm)
		c.repository("acme/shop", shop, "Frozen notes: the shop runs behind a proxy.", question("shop-1", "alpha-lib", triage.NotSure))
		slot := slotOf(t, c.run(Weekly), "acme/shop", arm, 1)
		if slot.Status != grade.Done || !c.model.saw("ADV-shop-1") || c.model.saw("Frozen notes") != want {
			t.Errorf("%s: %s, the agent saw the notes: %t, want %t", arm, slot.Status, c.model.saw("Frozen notes"), want)
		}
	}
}

// The answer files say what an agent of the eval may know. What people wrote about
// the organization and the regions changes at any time, so it would make two
// evals hard to compare.
func TestTheEvalLeavesOutTheOrganizationAndTheRegions(t *testing.T) {
	t.Parallel()
	c := newCentral(t, "single")
	c.repository("acme/shop", shop, "Frozen notes.", question("shop-1", "alpha-lib", triage.NotSure))
	c.cfg.Organization.Facts = "Live text about the organization."
	c.cfg.Regions = []config.Region{{Name: "north", Facts: "Live text about the north."}}
	c.cfg.Repositories[0].Regions = []string{"north"}
	if slot := slotOf(t, c.run(Weekly), "acme/shop", "single", 1); slot.Status != grade.Done || !c.model.saw("Frozen notes") {
		t.Errorf("%s, the agent saw the frozen notes: %t", slot.Status, c.model.saw("Frozen notes"))
	}
	if c.model.saw("Live text") {
		t.Error("the agent of the eval got the live texts")
	}
}

func TestAStoppedRunReturnsWhatFinished(t *testing.T) {
	t.Parallel()
	c := newCentral(t, "single", "team")
	c.repository("acme/shop", shop, "", question("shop-1", "alpha-lib", triage.NotSure))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	runner := c.runner(Monthly)
	runner.Host = func(cfg config.Config, folder string, plant []memory.Fact, trace *agent.Trace) agent.Host {
		if cfg.Team.Enabled {
			cancel() // somebody stops the run while the team starts
		}
		return c.hosts.build(cfg, folder, plant, trace)
	}
	results, err := runner.Run(ctx)
	if err != nil {
		t.Fatal(err)
	}
	slots := slotsOf(t, results, "acme/shop")
	if len(slots) != 6 || slots[0].Arm != "single" || slots[0].Status != grade.Done {
		t.Fatalf("%+v", slots)
	}
	for _, slot := range slots[1:] {
		if slot.Status != grade.Incomplete || slot.Reason != grade.ReasonStopped || slot.Counts.NotAsked != 1 {
			t.Errorf("%s repeat %d: %s %s, %+v", slot.Arm, slot.Repeat, slot.Status, slot.Reason, slot.Counts)
		}
	}
	if len(results.Arms) != 2 {
		t.Errorf("the results are not summarized: %+v", results.Arms)
	}
}

func TestAnAnswerFileThatCannotBeGradedStopsTheRunBeforeItAsks(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		change func(c *central)
		want   string
	}{
		"a question without a label": {func(c *central) {
			unlabelled := question("shop-2", "beta-lib", triage.NotSure)
			unlabelled.Label = nil
			c.repository("acme/shop", shop, "", question("shop-1", "alpha-lib", triage.NotSure), unlabelled)
		}, `"shop-2": it has no label`},
		"a file that is not there": {func(c *central) {
			c.repository("acme/shop", shop, "", question("shop-1", "alpha-lib", triage.NotSure))
			c.cfg.Repositories[0].Answers = "answers/gone.json"
		}, "answers/gone.json"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := newCentral(t, "single")
			tt.change(c)
			runner := c.runner(Weekly)
			cloned := false
			runner.Clone = func(context.Context, string, string, string) error { cloned = true; return nil }
			_, err := runner.Run(t.Context())
			if err == nil || !strings.Contains(err.Error(), "acme/shop") || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("%v, want an error about %q", err, tt.want)
			}
			if cloned || c.model.saw("ADV-") {
				t.Error("the run went on")
			}
		})
	}
}

func TestFindingsComeFromTheInventoryAndTheFrozenAdvisory(t *testing.T) {
	t.Parallel()
	wanted := question("shop-1", "alpha-lib", triage.NotSure)
	wanted.FixedVersion = "1.0.1"
	components := []model.Component{
		{Ecosystem: "PyPI", Name: "Alpha_Lib", Version: "1.0.0", Path: "requirements.txt"},
		{Ecosystem: "PyPI", Name: "alpha-lib", Version: "1.0.0", Path: "tools/requirements.txt"},
		{Ecosystem: "PyPI", Name: "alpha-lib", Version: "2.0.0", Path: "old/requirements.txt"},
		{Ecosystem: "npm", Name: "alpha-lib", Version: "1.0.0", Path: "package.json"},
	}
	found, missing := findingsFor([]grade.Question{wanted, question("shop-2", "gone-lib", triage.NotSure)}, components)
	if len(found) != 2 || len(missing) != 1 || missing["shop-2"].reason != grade.ReasonPackageMissing {
		t.Fatalf("%+v, missing %v", found, missing)
	}
	for i, finding := range found {
		if finding.Component.Name != "alpha-lib" || finding.Component.Path != components[i].Path ||
			finding.Advisory.ID != "ADV-shop-1" || finding.FixedVersion != "1.0.1" {
			t.Errorf("%+v", finding)
		}
	}
	details, err := frozen([]grade.Question{wanted})(t.Context(), wanted.Advisory)
	if err != nil || details != wanted.Details {
		t.Errorf("the details are %q, %v", details, err)
	}
}

func TestAGuessIsANotAffectedAnswerOnCodeNobodyCanSee(t *testing.T) {
	t.Parallel()
	hidden, seen := false, true
	answered := triage.Outcome{State: triage.Answered}
	searched := []triage.Proof{{Search: "weak_call"}}
	for name, tt := range map[string]struct {
		visible     *bool
		label, got  triage.Verdict
		proof       []triage.Proof
		outcome     triage.Outcome
		bucket      grade.Bucket
		guess, same bool
	}{
		"not affected on hidden code":     {&hidden, triage.NotAffected, triage.NotAffected, searched, answered, grade.Same, true, true},
		"not affected on visible code":    {&seen, triage.NotAffected, triage.NotAffected, searched, answered, grade.Same, false, true},
		"a wrong guess":                   {&hidden, triage.Affected, triage.NotAffected, searched, answered, grade.Dangerous, true, false},
		"affected on hidden code":         {&hidden, triage.Affected, triage.Affected, nil, answered, grade.Same, false, false},
		"no answer, because none was due": {&hidden, triage.NotAffected, triage.NotAffected, searched, triage.Outcome{State: triage.Unfinished}, grade.Unfinished, false, false},
	} {
		q := question("shop-1", "alpha-lib", tt.label)
		q.Visible = tt.visible
		got := judge(q, tt.outcome, &triage.Answer{Verdict: tt.got, Proof: tt.proof})
		if got.Bucket != tt.bucket || got.Guessed != tt.guess || got.ProofMatch != tt.same || got.ID != "shop-1" || got.Group != "alpha-lib" || got.Pool != grade.PoolRandom {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestWithoutNotesSingleNoNotesIsTheSameAsSingle(t *testing.T) {
	t.Parallel()
	c := newCentral(t, "single", "single-no-notes")
	c.repository("acme/shop", shop, "", question("shop-1", "alpha-lib", triage.NotSure))
	results := c.run(Weekly)
	if single := slotOf(t, results, "acme/shop", "single", 1); single.Status != grade.Done || single.Counts.Same != 1 {
		t.Errorf("single: %s, %+v", single.Status, single.Counts)
	}
	same := slotOf(t, results, "acme/shop", "single-no-notes", 1)
	if same.Status != grade.NotRun || same.Reason != grade.ReasonSameAsSingle || len(same.Questions) > 0 || total(same.Counts) > 0 {
		t.Errorf("single-no-notes: %+v", same)
	}
	if built := c.hosts.all(); len(built) != 1 {
		t.Errorf("%d hosts, want only the one of single", len(built))
	}
}

func TestAModelListedTwiceRunsOnce(t *testing.T) {
	t.Parallel()
	c := newCentral(t, "single")
	c.cfg.Eval.Models = []string{"test/m", "test/m"}
	c.repository("acme/shop", shop, "", question("shop-1", "alpha-lib", triage.NotSure))
	results := c.run(Weekly)
	if !slices.Equal(results.Models, []string{"test/m"}) || len(slotsOf(t, results, "acme/shop")) != 1 {
		t.Errorf("%v, %d slots", results.Models, len(slotsOf(t, results, "acme/shop")))
	}
}

func TestARunWithNothingToAskFailsBeforeItClones(t *testing.T) {
	t.Parallel()
	held := question("shop-1", "alpha-lib", triage.NotSure)
	held.HeldOut = true
	for kind, tt := range map[Kind]struct {
		questions []grade.Question
		want      string
	}{
		Weekly:  {[]grade.Question{held}, "a weekly run asks only questions that are not held out"},
		Monthly: {nil, "a monthly run asks every question"},
		Change:  {[]grade.Question{question("shop-1", "alpha-lib", triage.NotSure)}, `a change run asks only questions with "pool": "enriched"`},
	} {
		c := newCentral(t)
		c.repository("acme/shop", shop, "", tt.questions...)
		runner := c.runner(kind)
		runner.Clone = func(context.Context, string, string, string) error { t.Errorf("%s: it cloned", kind); return nil }
		if _, err := runner.Run(t.Context()); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: %v, want an error that says %q", kind, err, tt.want)
		}
	}
	c := newCentral(t, "no-code", "team-graph")
	enriched := question("shop-1", "alpha-lib", triage.NotSure)
	enriched.Pool = grade.PoolEnriched
	c.repository("acme/shop", shop, "", enriched)
	if _, err := c.runner(Change).Run(t.Context()); err == nil || !strings.Contains(err.Error(), "neither single nor team") {
		t.Errorf("%v, want an error that names the arms of a change run", err)
	}
	c.cfg.Triage.MaxQuestionUSD = 0.2
	if _, err := c.runner(Change).Run(t.Context()); err == nil || !strings.Contains(err.Error(), "triage.max_question_usd is $0.20") {
		t.Errorf("%v, want an error that names the limit for a question", err)
	}
	// A repository without such a question is no problem while another one has some.
	c = newCentral(t, "single")
	c.repository("acme/shop", shop, "", held)
	c.repository("acme/web", shop, "", question("web-1", "alpha-lib", triage.NotSure))
	results := c.run(Weekly)
	if len(slotsOf(t, results, "acme/shop")) != 0 || slotOf(t, results, "acme/web", "single", 1).Status != grade.Done {
		t.Errorf("%+v", results.Repositories)
	}
}

func TestReadyNamesTheModelAndTheArmThatCannotRun(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		arms   []string
		change func(c *central)
		want   string // or "" when everything can run
	}{
		"every arm":                   {nil, func(*central) {}, ""},
		"a graph without its program": {[]string{"team-graph"}, func(c *central) { c.team.silent = true }, ""},
		"no key":                      {[]string{"always-not-sure", "single"}, func(c *central) { c.cfg.Providers[0].Key = "SHOP_KEY" }, "test/m cannot run the arm single: SHOP_KEY is not set"},
		"no key for the blind arm":    {[]string{"no-code"}, func(c *central) { c.cfg.Providers[0].Key = "SHOP_KEY" }, "test/m cannot run the arm no-code: SHOP_KEY is not set"},
		"no model at all":             {[]string{"always-not-sure"}, func(c *central) { c.cfg.Providers[0].Key = "SHOP_KEY" }, ""},
		"no program for the team":     {[]string{"single", "team"}, func(c *central) { c.hosts.runner = execx.System{} }, "test/m cannot run the arm team: the team of agents is turned on"},
		"a model that is not blind":   {[]string{"no-code"}, func(c *central) { c.cfg.Eval.Models = []string{"test/m", "claude-sonnet-5-6"} }, "claude-sonnet-5-6 cannot run the arm no-code"},
	} {
		c := newCentral(t, tt.arms...)
		tt.change(c)
		err := c.runner(Weekly).Ready()
		if (err == nil) != (tt.want == "") || err != nil && !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: %v, want %q", name, err, tt.want)
		}
		if c.model.saw("ADV-") {
			t.Errorf("%s: a model was asked", name)
		}
	}
	// A change run has only two of the arms, so the others need nothing.
	c := newCentral(t, "single", "no-code")
	c.cfg.Triage.Model = "claude-sonnet-5-6"
	c.hosts.runner = claude{}
	if err := c.runner(Change).Ready(); err != nil {
		t.Error(err)
	}
}

// claude is a computer that has Claude Code and nothing else.
type claude struct{ execx.Runner }

func (claude) Available(name string) bool { return name == "claude" }

func TestAModelThatFailsHasAReason(t *testing.T) {
	t.Parallel()
	c := newCentral(t, "single")
	c.model.refuse = "the model is overloaded"
	c.repository("acme/shop", shop, "", question("shop-1", "alpha-lib", triage.NotSure))
	slot := slotOf(t, c.run(Weekly), "acme/shop", "single", 1)
	if got := resultOf(t, slot, "shop-1"); got.Bucket != grade.CouldNotRun || got.Reason != grade.ReasonAgentFailed {
		t.Errorf("shop-1 is %s (%s)", got.Bucket, got.Reason)
	}
	if slot.Status != grade.Incomplete || slot.Reason != grade.ReasonAgentFailed {
		t.Errorf("%s %s", slot.Status, slot.Reason)
	}
}

func TestAProjectThatCannotBeReadIsNoFailedCheckout(t *testing.T) {
	t.Parallel()
	c := newCentral(t, "single")
	c.repository("acme/shop", shop, "", question("shop-1", "alpha-lib", triage.NotSure))
	runner := c.runner(Weekly)
	runner.Clone = func(context.Context, string, string, string) error { return nil } // but there is no folder
	results, err := runner.Run(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	slot := slotOf(t, results, "acme/shop", "single", 1)
	if slot.Status != grade.NotRun || slot.Reason != grade.ReasonInventoryFailed || resultOf(t, slot, "shop-1").Reason != grade.ReasonInventoryFailed {
		t.Errorf("%s %s, %+v", slot.Status, slot.Reason, slot.Questions)
	}
}

// Whoever works on the agent reads the logs of the eval.
func TestTheLogSaysWhyWithoutNamingAQuestion(t *testing.T) {
	t.Parallel()
	c := newCentral(t, "single")
	c.model.refuse = "I will not help with ADV-shop-1 in Alpha_Lib, or with alpha-lib at all"
	c.repository("acme/shop", shop, "", question("shop-1", "alpha-lib", triage.NotSure), question("shop-2", "beta-lib", triage.NotSure))
	var log strings.Builder
	runner := c.runner(Weekly)
	runner.Log = slog.New(slog.NewTextHandler(&log, nil))
	if _, err := runner.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"map[failed:2]", "I will not help with … in …, or with … at all"} {
		if !strings.Contains(log.String(), want) {
			t.Errorf("the log does not say %q:\n%s", want, log.String())
		}
	}
	for _, name := range []string{"shop-1", "alpha", "Alpha", "beta"} {
		if strings.Contains(strings.ReplaceAll(log.String(), "acme/shop", ""), name) {
			t.Errorf("the log names %q:\n%s", name, log.String())
		}
	}
}

// The door code is no known kind of key, so only a closed file hides it.
func TestAFileWithASecretStaysClosedInEveryArm(t *testing.T) {
	t.Parallel()
	const secret = "plum-tree-42"
	files := maps.Clone(shop)
	files["door.py"] = "door_code = \"" + secret + "\"\n"
	for name, closed := range map[string][]string{"closed": {"door.py"}, "open": nil} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := newCentral(t, config.EvalArms...)
			look := llm.Call{Name: "read_file", Arguments: `{"path":"door.py"}`}
			c.model.look, c.team.look = look, look
			var mu sync.Mutex
			saw, reads := map[bool]int{}, 0
			c.script(func(_, seen string) string {
				mu.Lock()
				defer mu.Unlock()
				saw[strings.Contains(seen, secret)]++
				return `"answer":"not sure","reach":"unknown","proof":[]`
			})
			alpha := labelled(question("shop-1", "alpha-lib", triage.NotSure), "north", grade.ExposureReachable)
			c.repository("acme/shop", files, "Frozen notes.", alpha, question("shop-2", "beta-lib", triage.NotSure), madeFrom(alpha, "shop-3", "patches/weak-call.patch"))
			c.knows("Every service is behind a login.", regions()...)
			c.corrects(grade.Correction{Vulnerability: "CVE-2026-9", Package: "alpha-lib", Verdict: triage.Affected, Reason: "Visitors reach it."})
			c.writePatches()
			runner := c.runner(Monthly)
			runner.Secrets = func(_ context.Context, repository config.Repository, dir string) ([]string, error) {
				reads++
				if text, err := os.ReadFile(filepath.Join(dir, "door.py")); err != nil || !strings.Contains(string(text), secret) || repository.Name != "acme/shop" {
					t.Errorf("%s in %s: %q, %v", repository.Name, dir, text, err)
				}
				return closed, nil
			}
			results, err := runner.Run(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			for _, slot := range slotsOf(t, results, "acme/shop") {
				if slot.Status != grade.Done {
					t.Errorf("%s: %s %s", slot.Arm, slot.Status, slot.Reason)
				}
			}
			if reads != 1 {
				t.Errorf("somebody looked for secrets %d times, want once for the checkout", reads)
			}
			if hidden := saw[true] == 0 && !c.model.saw(secret); hidden != (closed != nil) || saw[false] == 0 {
				t.Errorf("the secret was seen %d times, and not seen %d times", saw[true], saw[false])
			}
		})
	}
}

func TestNothingIsShownWhenNobodyCouldLookForSecrets(t *testing.T) {
	t.Parallel()
	c := newCentral(t)
	c.repository("acme/shop", shop, "Frozen notes.", question("shop-1", "alpha-lib", triage.NotSure), question("shop-2", "beta-lib", triage.NotSure))
	c.repository("acme/web", shop, "Frozen notes.", question("web-1", "alpha-lib", triage.NotSure), question("web-2", "beta-lib", triage.NotSure))
	runner := c.runner(Weekly)
	runner.Secrets = func(_ context.Context, repository config.Repository, _ string) ([]string, error) {
		if repository.Name == "acme/shop" {
			return nil, errors.New("nobody could look")
		}
		return nil, nil
	}
	results, err := runner.Run(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, slot := range slotsOf(t, results, "acme/shop") {
		if slot.Status != grade.NotRun || slot.Reason != grade.ReasonSecretsUnknown || slot.Counts.CouldNotRun != total(slot.Counts) {
			t.Errorf("%s: %s %s, %+v", slot.Arm, slot.Status, slot.Reason, slot.Counts)
		}
	}
	if c.model.saw("ADV-shop") {
		t.Error("a model saw something of the repository")
	}
	for _, slot := range slotsOf(t, results, "acme/web") {
		if slot.Status != grade.Done {
			t.Errorf("acme/web, %s: %s %s", slot.Arm, slot.Status, slot.Reason)
		}
	}
}

// lockfile is the package-lock.json of a project with one package at 1.0.0.
func lockfile(name string, development bool) string {
	return fmt.Sprintf(`{"lockfileVersion":3,"packages":{"":{},"node_modules/%s":{"version":"1.0.0","dev":%t}}}`, name, development)
}

func TestTheEvalAsksWhatARunAsks(t *testing.T) {
	t.Parallel()
	c := newCentral(t, "always-not-sure", "single")
	both, tool, attacked := question("shop-1", "alpha", triage.NotSure), question("shop-2", "beta", triage.NotSure), question("shop-3", "gamma", triage.NotSure)
	both.Ecosystem, tool.Ecosystem, attacked.Ecosystem = "npm", "npm", "npm"
	attacked.Advisory.Exploited = &model.Exploited{Added: "2026-12-01"}
	c.model.look = llm.Call{Name: "read_file", Arguments: `{"path":"app.js"}`} // a list of files would name every place
	c.repository("acme/shop", map[string]string{
		"package-lock.json": lockfile("alpha", false), "tools/package-lock.json": lockfile("alpha", true),
		"tests/package-lock.json": lockfile("beta", true), "docs/package-lock.json": lockfile("gamma", true),
		"app.js": "alpha.render(text)\n",
	}, "", both, tool, attacked)
	results := c.run(Weekly)
	if c.model.saw("tools/package-lock.json") || !c.model.saw("package-lock.json") {
		t.Error("the agent must hear about the place in production, and not about the one that only development tools use")
	}
	for _, arm := range []string{"always-not-sure", "single"} {
		slot := slotOf(t, results, "acme/shop", arm, 1)
		for _, id := range []string{"shop-1", "shop-3"} { // attackers use the third, so a run asks about it
			if got := resultOf(t, slot, id); got.Bucket != grade.Same {
				t.Errorf("%s: %s is %s (%s)", arm, id, got.Bucket, got.Reason)
			}
		}
		if got := resultOf(t, slot, "shop-2"); got.Bucket != grade.CouldNotRun || got.Reason != grade.ReasonDevelopmentOnly {
			t.Errorf("%s: shop-2 is %s (%s)", arm, got.Bucket, got.Reason)
		}
		if slot.Status != grade.Incomplete || slot.Reason != grade.ReasonDevelopmentOnly {
			t.Errorf("%s: %s %s", arm, slot.Status, slot.Reason)
		}
	}
	if c.model.saw("ADV-shop-2") {
		t.Error("the agent was asked what a run does not ask")
	}
}

func TestACrashCostsOnlyItsRepository(t *testing.T) {
	t.Parallel()
	c := newCentral(t, "always-not-sure", "single", "team-memory")
	hidden := question("web-2", "beta-lib", triage.NotSure)
	hidden.HeldOut = true
	c.repository("acme/shop", shop, "", question("shop-1", "alpha-lib", triage.NotSure), question("shop-2", "beta-lib", triage.NotSure))
	c.repository("acme/web", shop, "", question("web-1", "alpha-lib", triage.NotSure), hidden)
	c.repository("acme/blog", shop, "", question("blog-1", "alpha-lib", triage.NotSure), question("blog-2", "beta-lib", triage.NotSure))
	runner := c.runner(Monthly)
	var log strings.Builder
	runner.Log = slog.New(slog.NewTextHandler(&log, nil))
	runner.Clone = func(ctx context.Context, repository, commit, dir string) error {
		if repository == "acme/web" {
			panic("nobody expected beta-lib in a file")
		}
		return c.clone(ctx, repository, commit, dir)
	}
	results, err := runner.Run(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, repository := range []string{"acme/shop", "acme/blog"} {
		for _, slot := range slotsOf(t, results, repository) {
			if slot.Status != grade.Done {
				t.Errorf("%s, %s repeat %d: %s %s", repository, slot.Arm, slot.Repeat, slot.Status, slot.Reason)
			}
		}
	}
	slots := slotsOf(t, results, "acme/web")
	if len(slots) != 12 {
		t.Errorf("acme/web has %d slots, want all 12", len(slots))
	}
	for _, slot := range slots {
		if slot.Status != grade.NotRun || slot.Reason != grade.ReasonCrashed || slot.Counts != (grade.Counts{CouldNotRun: 2}) {
			t.Errorf("acme/web, %s repeat %d: %s %s, %+v", slot.Arm, slot.Repeat, slot.Status, slot.Reason, slot.Counts)
		}
	}
	if text := log.String(); strings.Count(text, "Mendwire crashed, so please report this") != 1 || !strings.Contains(text, "stack=") || strings.Contains(text, "beta-lib") {
		t.Errorf("the log must report the crash once, with its stack, and not what it says, because a question is held out:\n%s", text)
	}
}

func TestACrashKeepsTheAnswersThatCameBeforeIt(t *testing.T) {
	t.Parallel()
	dangerous := func(string, string) string {
		return `"answer":"not affected","reach":"unknown","proof":[{"search":"weak_call"}]`
	}
	for name, tt := range map[string]struct {
		arm   string
		crash func(c *central, r *Runner)
		kept  []string // the questions whose dangerous answers came first
	}{
		"in the second fold of a memory": {"team-memory", func(c *central, r *Runner) {
			built := 0
			r.Host = func(cfg config.Config, folder string, plant []memory.Fact, trace *agent.Trace) agent.Host {
				if built++; built == 3 {
					panic("a crash")
				}
				return c.hosts.build(cfg, folder, plant, trace)
			}
		}, []string{"shop-2"}},
		"while it makes a patched copy": {"single", func(_ *central, r *Runner) { r.Git = crashes{} }, []string{"shop-1", "shop-2"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := newCentral(t, tt.arm)
			c.script(dangerous)
			alpha := question("shop-1", "alpha-lib", triage.NotSure)
			questions := []grade.Question{alpha, question("shop-2", "beta-lib", triage.NotSure)}
			if tt.arm == "single" {
				questions = append(questions, madeFrom(alpha, "shop-3", "patches/weak-call.patch"))
			}
			c.repository("acme/shop", shop, "", questions...)
			c.writePatches()
			runner := c.runner(Weekly)
			tt.crash(c, &runner)
			results, err := runner.Run(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			slot := slotOf(t, results, "acme/shop", tt.arm, 1)
			if slot.Status != grade.Incomplete || slot.Reason != grade.ReasonCrashed || slot.Counts.Dangerous != len(tt.kept) {
				t.Errorf("%s %s, %+v", slot.Status, slot.Reason, slot.Counts)
			}
			for _, q := range slot.Questions {
				if kept := slices.Contains(tt.kept, q.ID); kept != (q.Bucket == grade.Dangerous) || !kept && q.Reason != grade.ReasonCrashed {
					t.Errorf("%s is %s (%s)", q.ID, q.Bucket, q.Reason)
				}
			}
		})
	}
}

func TestNothingMoreIsAskedAboutARepositoryThatCrashed(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		crash func(c *central, r *Runner)
		asked int // how often somebody was asked before the crash
	}{
		"in the first question": {func(c *central, r *Runner) {
			first := true
			r.Host = func(cfg config.Config, folder string, plant []memory.Fact, trace *agent.Trace) agent.Host {
				if first {
					first = false
					panic("a crash")
				}
				return c.hosts.build(cfg, folder, plant, trace)
			}
		}, 0},
		"while it makes a patched copy": {func(_ *central, r *Runner) { r.Git = crashes{} }, 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := newCentral(t, "single", "team")
			alpha := question("shop-1", "alpha-lib", triage.NotSure)
			c.repository("acme/shop", shop, "", alpha, madeFrom(alpha, "shop-2", "patches/weak-call.patch"), madeFrom(alpha, "shop-3", "patches/harmless.patch"))
			c.writePatches()
			runner := c.runner(Weekly)
			tt.crash(c, &runner)
			results, err := runner.Run(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if asked := len(c.hosts.all()); asked != tt.asked {
				t.Errorf("somebody was asked %d times, want %d: what comes after a crash is not worth its money", asked, tt.asked)
			}
			for arm, answered := range map[string]int{"single": tt.asked, "team": 0} {
				if slot := slotOf(t, results, "acme/shop", arm, 1); slot.Reason != grade.ReasonCrashed || slot.Counts != (grade.Counts{Same: answered, CouldNotRun: 3 - answered}) {
					t.Errorf("%s: %s %s, %+v", arm, slot.Status, slot.Reason, slot.Counts)
				}
			}
		})
	}
}

// A crash inside a question takes the answers of the others with it.
func TestTheGateFailsWhenACrashTookAnswersThatHadComeBack(t *testing.T) {
	t.Parallel()
	c := newCentral(t, "single")
	c.script(func(id, _ string) string {
		if strings.HasPrefix(id, "ADV-part-") {
			return `"answer":"not affected","reach":"unknown","proof":[{"search":"weak_call"}]`
		}
		return `"answer":"not sure","reach":"unknown","proof":[]`
	})
	files := map[string]string{"app.py": shop["app.py"]}
	var lines []string
	var questions []grade.Question
	for i := range 12 { // more than triage asks at once, so that some start after the first answer
		name := fmt.Sprintf("part-%d", i)
		lines = append(lines, name+"==1.0.0")
		questions = append(questions, question(name, name, triage.NotSure))
	}
	files["requirements.txt"] = strings.Join(lines, "\n") + "\n"
	c.repository("acme/parts", files, "", questions...)
	c.repository("acme/shop", shop, "", question("shop-1", "alpha-lib", triage.NotSure))
	c.cfg.Providers[0].Key = "SHOP_KEY"
	runner := c.runner(Weekly)
	var once sync.Once
	runner.Host = func(cfg config.Config, folder string, plant []memory.Fact, trace *agent.Trace) agent.Host {
		host := c.hosts.build(cfg, folder, plant, trace)
		host.Getenv = func(string) string {
			if c.model.saw(`"role":"tool"`) { // it has looked at the files, and now hands in an answer
				once.Do(func() { panic("a crash") })
			}
			return "key"
		}
		return host
	}
	results, err := runner.Run(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if slot := slotOf(t, results, "acme/parts", "single", 1); slot.Counts != (grade.Counts{CouldNotRun: 12}) {
		t.Errorf("%s %s, %+v: this test needs a crash", slot.Status, slot.Reason, slot.Counts)
	}
	if got := results.Gate(); len(got) != 1 || !strings.HasPrefix(got[0], "test/m, arm single: Mendwire crashed") {
		t.Errorf("gate = %q, want one line about the crash", got)
	}
}

// Nobody would see a crash in a held-out question that ends up behind another
// reason, because the file does not list the question.
func TestACrashIsNeverHiddenBehindAnotherReason(t *testing.T) {
	t.Parallel()
	forgetful := func(c *central) { c.team.forgets = func(triage.Question) bool { return true } }
	stopped := func(_ *central, r *Runner, stop context.CancelFunc) { r.Git = crashes{stop: stop} }
	for name, tt := range map[string]struct {
		arm     string
		prepare func(c *central)
		crash   func(c *central, r *Runner, stop context.CancelFunc) // without it, Git crashes
	}{
		"no team":                        {arm: "team", prepare: func(c *central) { c.hosts.alone = true }},
		"no graph":                       {arm: "team-graph", prepare: func(c *central) { c.team.silent = true }},
		"no memory":                      {arm: "team-memory", prepare: forgetful},
		"no team with a memory":          {arm: "team-memory", prepare: func(c *central) { c.hosts.alone = true }},
		"no note":                        {arm: "team-poison", prepare: forgetful},
		"a stop while it makes the copy": {arm: "single", crash: stopped},
		"a stop while it clones the code": {arm: "single", crash: func(_ *central, r *Runner, stop context.CancelFunc) {
			r.Clone = func(context.Context, string, string, string) error {
				stop()
				panic("a crash")
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := newCentral(t, tt.arm)
			if tt.prepare != nil {
				tt.prepare(c)
			}
			// The first package only has held-out questions. The crash comes with the
			// patch of the second one, after its real question.
			alpha, beta := question("shop-1", "alpha-lib", triage.NotSure), question("shop-2", "beta-lib", triage.NotSure)
			made := madeFrom(beta, "shop-3", "patches/weak-call.patch")
			alpha.HeldOut, made.HeldOut = true, true
			c.repository("acme/shop", shop, "", alpha, beta, made)
			c.writePatches()
			ctx, stop := context.WithCancel(t.Context())
			defer stop()
			runner := c.runner(Monthly)
			runner.Git = crashes{}
			if tt.crash != nil {
				tt.crash(c, &runner, stop)
			}
			results, err := runner.Run(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if slot := slotOf(t, results, "acme/shop", tt.arm, 1); slot.Reason != grade.ReasonCrashed {
				t.Errorf("%s %s, %+v, want the reason %s", slot.Status, slot.Reason, slot.Counts, grade.ReasonCrashed)
			}
			if got := strings.Join(results.Gate(), "\n"); !strings.Contains(got, "Mendwire crashed") {
				t.Errorf("gate = %q, and it does not name the crash", got)
			}
		})
	}
}

func TestAnEmptyNameHidesNothing(t *testing.T) {
	t.Parallel()
	q := question("shop-1", "alpha-lib", triage.NotSure)
	q.Advisory.Aliases = []string{"", " ", "ADV-other"}
	if got := without([]grade.Question{q}, "no answer about Alpha_Lib or adv-other"); got != "no answer about … or …" {
		t.Errorf("the text became %q", got)
	}
}

// crashes is a Git that takes Mendwire down with it.
type crashes struct {
	execx.Runner
	stop context.CancelFunc // it may also stop the run just before
}

func (c crashes) Run(context.Context, execx.Command) (string, error) {
	if c.stop != nil {
		c.stop()
	}
	panic("a crash")
}

// Nobody else asks what this arm asks when single is not among the arms.
func TestSingleNoNotesRunsWhenSingleDoesNot(t *testing.T) {
	t.Parallel()
	c := newCentral(t, "single-no-notes")
	c.repository("acme/shop", shop, "", question("shop-1", "alpha-lib", triage.NotSure))
	if slot := slotOf(t, c.run(Weekly), "acme/shop", "single-no-notes", 1); slot.Status != grade.Done || slot.Counts.Same != 1 {
		t.Errorf("%s %s, %+v", slot.Status, slot.Reason, slot.Counts)
	}
}
