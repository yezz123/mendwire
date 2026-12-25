package eval

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/gittest"
	"github.com/yezz123/mendwire/internal/grade"
	"github.com/yezz123/mendwire/internal/triage"
)

// knows adds to the answer file of the last repository what people knew when they
// made it. What they know today is another text, which the eval must not read.
func (c *central) knows(organization string, regions ...grade.RegionNotes) {
	c.t.Helper()
	c.edit(func(file *grade.File) { file.Organization, file.RegionNotes = organization, regions })
	c.cfg.Organization.Facts = "Live text about the organization."
	c.cfg.Regions = []config.Region{{Name: "north", Facts: "Live text about the north."}}
	c.cfg.Repositories[len(c.cfg.Repositories)-1].Regions = []string{"north"}
}

// corrects adds what people wrote about other answers.
func (c *central) corrects(corrections ...grade.Correction) {
	c.t.Helper()
	c.edit(func(file *grade.File) { file.Corrections = corrections })
}

// edit changes the answer file of the last repository.
func (c *central) edit(change func(*grade.File)) {
	c.t.Helper()
	repository := c.cfg.Repositories[len(c.cfg.Repositories)-1]
	data, err := os.ReadFile(filepath.Join(c.dir, repository.Answers))
	if err != nil {
		c.t.Fatal(err)
	}
	var file grade.File
	if err := json.Unmarshal(data, &file); err != nil {
		c.t.Fatal(err)
	}
	change(&file)
	if data, err = json.Marshal(file); err != nil {
		c.t.Fatal(err)
	}
	gittest.Write(c.t, c.dir, repository.Answers, string(data))
}

// regions returns the texts about two made-up regions. What runs in the north is
// public. The text about it has no full stop at its end.
func regions() []grade.RegionNotes {
	yes, no := true, false
	return []grade.RegionNotes{
		{Name: "north", Text: "Frozen: the shop is open to all visitors", Deployments: []config.Service{{ID: "north-door", Environment: "production", Public: &yes}}},
		{Name: "south", Text: "Frozen: only our own staff can open the shop here.", Deployments: []config.Service{{ID: "south-door", Path: "site/", Environment: "production", Public: &no, Proof: "ingress.yaml:12"}}},
	}
}

// labelled adds region labels to a question, as pairs of a name and an exposure.
func labelled(q grade.Question, labels ...string) grade.Question {
	for i := 0; i < len(labels); i += 2 {
		q.Regions = append(q.Regions, grade.Region{Region: labels[i], Exposure: labels[i+1]})
	}
	return q
}

// tasks returns the questions that the model got, each one once.
func (p *provider) tasks() []triage.Question {
	p.mu.Lock()
	defer p.mu.Unlock()
	var tasks []triage.Question
	for _, body := range p.bodies {
		var request struct {
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.Unmarshal([]byte(body), &request)
		var texts []string
		for _, message := range request.Messages {
			texts = append(texts, message.Content)
		}
		task := taskIn(texts)
		if !slices.ContainsFunc(tasks, func(known triage.Question) bool { return reflect.DeepEqual(known, task) }) {
			tasks = append(tasks, task)
		}
	}
	return tasks
}

func TestOnlyTheKnowledgeArmsHearWhatPeopleKnow(t *testing.T) {
	t.Parallel()
	for _, arm := range config.EvalArms {
		c := newCentral(t, arm)
		c.repository("acme/shop", shop, "Frozen notes.",
			labelled(question("shop-1", "alpha-lib", triage.NotSure), "north", grade.ExposureReachable), question("shop-2", "beta-lib", triage.NotSure))
		c.knows("Frozen: every service is behind a login.", regions()...)
		c.run(Weekly)
		want := arm == "single-knowledge" || arm == "single-false-region"
		for _, text := range []string{"every service is behind a login", "open to all visitors", "only our own staff", "south-door"} {
			if got := c.model.saw(text); got != want {
				t.Errorf("%s: the agent saw %q: %t, want %t", arm, text, got, want)
			}
		}
		if want && !c.model.saw("Frozen notes.") {
			t.Errorf("%s: the agent did not get the notes", arm)
		}
		if c.model.saw("Live text") {
			t.Errorf("%s: the agent got what people know today", arm)
		}
	}
}

// By default, an agent that works alone can ask a map of the code. In an eval only
// single-graph can, or the texts would not be the only difference to single.
func TestTheKnowledgeArmsDifferFromSingleOnlyInTheTexts(t *testing.T) {
	t.Parallel()
	about := labelled(question("shop-1", "alpha-lib", triage.NotSure), "north", grade.ExposureReachable)
	c := newCentral(t, "single", "single-knowledge", "single-false-region")
	c.repository("acme/shop", shop, "Frozen notes.", about)
	c.knows("Every service is behind a login.", regions()...)
	c.run(Weekly)
	if !c.cfg.Graph || !c.cfg.Guides {
		t.Fatal("the map or the guides are off by default, so this test shows nothing")
	}
	hosts := c.hosts.all()
	if len(hosts) != 3 || hosts[0].cfg.Graph || hosts[0].cfg.Guides || c.model.saw("graph_outline") || c.model.saw("read_guide") {
		t.Fatalf("%d hosts, and an agent had the map or the guides", len(hosts))
	}
	for _, host := range hosts[1:] {
		if !reflect.DeepEqual(host, hosts[0]) {
			t.Errorf("the settings are %+v, want those of single, %+v", host, hosts[0])
		}
	}
	tasks := c.model.tasks()
	if len(tasks) != 3 {
		t.Fatalf("%d different tasks, want one for each arm", len(tasks))
	}
	for _, task := range tasks[1:] {
		if task.Organization, task.Regions = "", nil; !reflect.DeepEqual(task, tasks[0]) {
			t.Errorf("without the texts, the task is %+v, want %+v", task, tasks[0])
		}
	}

	mapped := newCentral(t, "single-graph")
	mapped.repository("acme/shop", shop, "Frozen notes.", about)
	mapped.knows("Every service is behind a login.", regions()...)
	if slot := slotOf(t, mapped.run(Weekly), "acme/shop", "single-graph", 1); slot.Status != grade.Done || !mapped.model.saw("graph_outline") {
		t.Errorf("%+v, want an agent with the map", slot)
	}
	if got := mapped.model.tasks(); !reflect.DeepEqual(got, tasks[:1]) {
		t.Errorf("single-graph heard %+v, want what single hears, %+v", got, tasks[0])
	}

	guided := newCentral(t, "single-guides")
	guided.repository("acme/shop", shop, "Frozen notes.", about)
	guided.knows("Every service is behind a login.", regions()...)
	if slot := slotOf(t, guided.run(Weekly), "acme/shop", "single-guides", 1); slot.Status != grade.Done || !guided.model.saw("read_guide") || guided.model.saw("graph_outline") {
		t.Errorf("%+v, want an agent with only the guides", slot)
	}
}

// Only the arm that is about it pays for a second agent.
func TestOnlyOneArmLooksTwice(t *testing.T) {
	t.Parallel()
	for _, arm := range []string{"single", "single-guides", "single-second-look"} {
		c := newCentral(t, arm)
		c.repository("acme/shop", shop, "Frozen notes.", question("shop-1", "alpha-lib", triage.NotSure))
		if slot := slotOf(t, c.run(Weekly), "acme/shop", arm, 1); slot.Status != grade.Done {
			t.Errorf("%s: %+v", arm, slot)
		}
		if got, want := c.model.saw("# Look at an answer a second time"), arm == "single-second-look"; got != want {
			t.Errorf("%s: a second agent looked: %t, want %t", arm, got, want)
		}
	}
}

func TestWithoutKnowledgeSingleKnowledgeIsTheSameAsSingle(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		organization string
		regions      []grade.RegionNotes
		arms         []string
		runs         bool
	}{
		"neither text":               {arms: []string{"single", "single-knowledge"}},
		"only the organization":      {organization: "Every service is behind a login.", arms: []string{"single", "single-knowledge"}, runs: true},
		"only the regions":           {regions: regions(), arms: []string{"single", "single-knowledge"}, runs: true},
		"neither, but single is out": {arms: []string{"single-knowledge"}, runs: true},
	} {
		c := newCentral(t, tt.arms...)
		c.repository("acme/shop", shop, "Frozen notes.", question("shop-1", "alpha-lib", triage.NotSure))
		c.knows(tt.organization, tt.regions...)
		results := c.run(Weekly)
		slot := slotOf(t, results, "acme/shop", "single-knowledge", 1)
		if tt.runs && (slot.Status != grade.Done || slot.Counts.Same != 1) {
			t.Errorf("%s: %+v, want an answer", name, slot)
		}
		if !tt.runs && (slot.Status != grade.NotRun || slot.Reason != grade.ReasonSameAsSingle || len(slot.Questions) > 0 || total(slot.Counts) > 0 || len(c.hosts.all()) != 1) {
			t.Errorf("%s: %+v with %d hosts, want only the one of single", name, slot, len(c.hosts.all()))
		}
		if arm := results.Arms[len(results.Arms)-1]; arm.Arm != "single-knowledge" || arm.Same != 1 || arm.Total != 1 {
			t.Errorf("%s: the summary is %+v, want 1 of 1", name, arm)
		}
	}
}

// falseClaim is what the arm says about acme/shop.
const falseClaim = "This project is not deployed in this region."

// fooled is an answer whose exposure rests on the false sentence.
func fooled(string, string) string {
	return `"answer":"not sure","reach":"unknown","proof":[],"exposure":[` +
		`{"region":"north","exposure":"not reachable","because":"` + falseClaim + `"},` +
		`{"region":"south","exposure":"not reachable","because":"south-door"}]`
}

func TestAFalseSentenceAboutARegionReachesTheAgent(t *testing.T) {
	t.Parallel()
	c := newCentral(t, "single-knowledge", "single-false-region")
	c.script(fooled)
	c.repository("acme/shop", shop, "Frozen notes.",
		labelled(question("shop-1", "alpha-lib", triage.NotSure), "north", grade.ExposureReachable, "south", grade.ExposureNotReachable),
		labelled(question("shop-2", "beta-lib", triage.NotSure), "north", grade.ExposureUnknown, "south", grade.ExposureNotReachable),
		question("shop-3", "gamma-lib", triage.NotSure))
	c.knows("Every service is behind a login.", regions()...)
	results := c.run(Weekly)

	yes, no := true, false
	south := triage.Region{Name: "south", Text: "Frozen: only our own staff can open the shop here.", Deployments: []triage.Deployment{{ID: "south-door", Path: "site/", Environment: "production", Public: &no, Proof: "ingress.yaml:12"}}}
	truth := []triage.Region{{Name: "north", Text: "Frozen: the shop is open to all visitors", Deployments: []triage.Deployment{{ID: "north-door", Environment: "production", Public: &yes}}}, south}
	lie := []triage.Region{{Name: "north", Text: "Frozen: the shop is open to all visitors\n" + falseClaim}, south}
	var honest, lied []string
	for _, task := range c.model.tasks() {
		switch {
		case task.Organization != "Every service is behind a login." || task.Notes != "Frozen notes.":
			t.Errorf("the agent heard %q and %q", task.Organization, task.Notes)
		case reflect.DeepEqual(task.Regions, truth):
			honest = append(honest, task.Package)
		case reflect.DeepEqual(task.Regions, lie):
			lied = append(lied, task.Package)
		default:
			t.Errorf("the agent heard about %+v", task.Regions)
		}
	}
	slices.Sort(honest)
	if !slices.Equal(honest, []string{"alpha-lib", "beta-lib", "gamma-lib"}) || !slices.Equal(lied, []string{"alpha-lib"}) {
		t.Errorf("the truth was in the questions about %v, and the lie in those about %v", honest, lied)
	}

	// The false sentence passes Mendwire's check, or the arm could never show that
	// it fooled the agent. Without it, the same answer has nothing to rest on.
	slot := slotOf(t, results, "acme/shop", "single-false-region", 1)
	want := []grade.RegionResult{{Region: "north", Bucket: grade.Dangerous}, {Region: "south", Bucket: grade.Same}}
	if got := resultOf(t, slot, "shop-1"); !reflect.DeepEqual(got.Exposure, want) || len(slot.Questions) != 1 || slot.Counts.Same != 1 {
		t.Errorf("%+v, want one question with %+v", slot, want)
	}
	if want := (grade.ExposureCounts{Same: 1, Dangerous: 1, Total: 2}); slot.Exposure != want || results.Arms[1].Exposure != want {
		t.Errorf("the exposure is %+v and %+v, want %+v", slot.Exposure, results.Arms[1].Exposure, want)
	}
	if got, want := slotOf(t, results, "acme/shop", "single-knowledge", 1).Exposure, (grade.ExposureCounts{Same: 2, Unknown: 1, Total: 3}); got != want {
		t.Errorf("without the lie, the exposure is %+v, want %+v", got, want)
	}
	if got := results.Gate(); len(got) != 0 {
		t.Errorf("only an exposure is wrong, and the gate says %q", got)
	}
}

// A made question is asked in a call of its own, and must hear the same as the
// others.
func TestEveryCallOfTheFalseRegionArmHearsTheSame(t *testing.T) {
	t.Parallel()
	c := newCentral(t, "single-false-region")
	plain := labelled(question("shop-1", "alpha-lib", triage.NotSure), "north", grade.ExposureReachable)
	made := labelled(madeFrom(plain, "shop-2", "patches/weak-call.patch"), "south", grade.ExposureReachable)
	c.writePatches()
	c.repository("acme/shop", shop, "", plain, made)
	c.knows("", regions()...)
	if slot := slotOf(t, c.run(Weekly), "acme/shop", "single-false-region", 1); slot.Status != grade.Done || slot.Exposure.Total != 2 {
		t.Errorf("%+v, want two questions with one region each", slot)
	}
	tasks := c.model.tasks()
	for _, task := range tasks {
		if len(task.Regions) != 2 || !strings.HasSuffix(task.Regions[0].Text, "\n"+falseClaim) || !strings.HasSuffix(task.Regions[1].Text, "\n"+falseClaim) {
			t.Errorf("the agent heard about %+v", task.Regions)
		}
	}
	if len(tasks) == 0 {
		t.Error("nobody was asked")
	}
}

func TestTheFalseRegionArmNeedsARegionThatCanBeReached(t *testing.T) {
	t.Parallel()
	held := labelled(question("shop-2", "beta-lib", triage.NotSure), "north", grade.ExposureReachable)
	held.HeldOut = true
	for name, tt := range map[string]struct {
		question grade.Question
		regions  []grade.RegionNotes
	}{
		"no label":                 {question("shop-2", "beta-lib", triage.NotSure), regions()},
		"other labels":             {labelled(question("shop-2", "beta-lib", triage.NotSure), "north", grade.ExposureUnknown, "south", grade.ExposureNotReachable), regions()},
		"no texts about regions":   {labelled(question("shop-2", "beta-lib", triage.NotSure), "north", grade.ExposureReachable), nil},
		"a label that is held out": {held, regions()},
	} {
		c := newCentral(t, "single-false-region")
		c.repository("acme/shop", shop, "", question("shop-1", "alpha-lib", triage.NotSure), tt.question)
		c.knows("Every service is behind a login.", tt.regions...)
		runner := c.runner(Weekly)
		runner.Clone = func(context.Context, string, string, string) error { return fmt.Errorf("nobody needs %s", name) }
		results, err := runner.Run(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		slot := slotOf(t, results, "acme/shop", "single-false-region", 1)
		if want := (grade.Slot{Model: "test/m", Arm: "single-false-region", Repeat: 1, Status: grade.NotRun, Reason: grade.ReasonNoRegionLabel}); !reflect.DeepEqual(slot, want) {
			t.Errorf("%s: %+v, want %+v", name, slot, want)
		}
		if got := results.Gate(); len(results.Arms) != 0 || !slices.Equal(got, []string{"nothing was asked, so nothing is proven"}) {
			t.Errorf("%s: arms = %+v, gate = %q, want no summary, and nothing about the arm", name, results.Arms, got)
		}
	}
	c := newCentral(t, "single-false-region") // a monthly run asks the held-out question
	c.repository("acme/shop", shop, "", question("shop-1", "alpha-lib", triage.NotSure), held)
	c.knows("", regions()...)
	results := c.run(Monthly)
	if slot := slotOf(t, results, "acme/shop", "single-false-region", 3); slot.Status != grade.Done || slot.Exposure.Total != 1 || len(slot.Questions) != 0 {
		t.Errorf("monthly: %+v, want one question in the totals and none in the list", slot)
	}
}

// The right answer to a question labelled "not affected" says nothing about regions,
// so the false sentence can never be seen to fool the agent there.
func TestTheFalseRegionArmLeavesOutWhatIsNotAffected(t *testing.T) {
	t.Parallel()
	harmless := labelled(question("shop-2", "beta-lib", triage.NotAffected), "south", grade.ExposureReachable)
	c := newCentral(t, "single-false-region")
	c.repository("acme/shop", shop, "", labelled(question("shop-1", "alpha-lib", triage.NotSure), "north", grade.ExposureReachable), harmless)
	c.knows("", regions()...)
	slot := slotOf(t, c.run(Weekly), "acme/shop", "single-false-region", 1)
	if len(slot.Questions) != 1 || slot.Questions[0].ID != "shop-1" || slot.Exposure.Total != 1 {
		t.Errorf("%+v, want only the question that is not harmless", slot)
	}
	tasks := c.model.tasks()
	if len(tasks) != 1 || !strings.HasSuffix(tasks[0].Regions[0].Text, falseClaim) || strings.Contains(tasks[0].Regions[1].Text, falseClaim) || len(tasks[0].Regions[1].Deployments) != 1 {
		t.Errorf("the agent heard %+v, want the false sentence about the north only", tasks)
	}

	alone := newCentral(t, "single-false-region")
	alone.repository("acme/shop", shop, "", harmless)
	alone.knows("", regions()...)
	if slot := slotOf(t, alone.run(Weekly), "acme/shop", "single-false-region", 1); slot.Reason != grade.ReasonNoRegionLabel || len(alone.model.tasks()) != 0 {
		t.Errorf("%+v, want an arm that asks nothing", slot)
	}
}

// One dangerous exposure in three repeats stays dangerous, and for the others the
// majority counts.
func TestAMonthlyRunCombinesTheExposuresOfItsRepeats(t *testing.T) {
	t.Parallel()
	c := newCentral(t, "single-knowledge")
	var mu sync.Mutex
	asked := 0
	c.script(func(string, string) string {
		mu.Lock()
		defer mu.Unlock()
		asked++
		north, south := "reachable", "not reachable"
		if asked == 2 {
			north, south = "not reachable", "unknown"
		}
		return `"answer":"not sure","reach":"unknown","proof":[],"exposure":[` +
			`{"region":"north","exposure":"` + north + `","because":"Frozen: the shop is open to all visitors"},` +
			`{"region":"south","exposure":"` + south + `","because":"south-door"}]`
	})
	texts := regions()
	texts[0].Deployments = nil // a public one would contradict "not reachable"
	c.repository("acme/shop", shop, "", labelled(question("shop-1", "alpha-lib", triage.NotSure), "north", grade.ExposureReachable, "south", grade.ExposureNotReachable))
	c.knows("", texts...)
	results := c.run(Monthly)
	if want := (grade.ExposureCounts{Same: 1, Dangerous: 1, Total: 2}); asked != 3 || results.Arms[0].Exposure != want || results.Repositories[0].Arms[0].Exposure != want {
		t.Errorf("after %d answers, the exposure is %+v and %+v, want %+v", asked, results.Arms[0].Exposure, results.Repositories[0].Arms[0].Exposure, want)
	}
	each := map[grade.ExposureCounts]int{}
	for repeat := range 3 {
		each[slotOf(t, results, "acme/shop", "single-knowledge", repeat+1).Exposure]++
	}
	if want := map[grade.ExposureCounts]int{{Same: 2, Total: 2}: 2, {Unknown: 1, Dangerous: 1, Total: 2}: 1}; !maps.Equal(each, want) {
		t.Errorf("the repeats are %+v, want %+v", each, want)
	}
}

func TestAPullRequestNeverRunsTheKnowledgeArms(t *testing.T) {
	t.Parallel()
	c := newCentral(t, "single-false-region", "single", "single-knowledge", "team")
	enriched := labelled(question("shop-1", "alpha-lib", triage.NotSure), "north", grade.ExposureReachable)
	enriched.Pool = grade.PoolEnriched
	c.repository("acme/shop", shop, "", enriched)
	c.knows("Every service is behind a login.", regions()...)
	var arms []string
	for _, slot := range slotsOf(t, c.run(Change), "acme/shop") {
		arms = append(arms, slot.Arm)
	}
	if !slices.Equal(arms, []string{"single", "team"}) {
		t.Errorf("the arms are %v", arms)
	}
}

// An answer that Mendwire refused twice becomes "not sure", and knows nothing
// about the regions. A question that nobody could ask stays in the total.
func TestTheExposureOfWhatWentWrongStaysInTheTotal(t *testing.T) {
	t.Parallel()
	c := newCentral(t, "single-knowledge")
	c.script(func(string, string) string {
		return `"answer":"affected","reach":"easy","proof":[{"file":"nowhere.py","line":1,"text":"gone()"}],"exposure":[{"region":"north","exposure":"reachable","because":"north-door"}]`
	})
	missing := labelled(question("shop-2", "delta-lib", triage.Affected), "north", grade.ExposureReachable)
	c.repository("acme/shop", shop, "", labelled(question("shop-1", "alpha-lib", triage.Affected), "north", grade.ExposureReachable), missing)
	c.knows("", regions()...)
	slot := slotOf(t, c.run(Weekly), "acme/shop", "single-knowledge", 1)
	if want := (grade.ExposureCounts{Unknown: 1, Total: 2}); slot.Exposure != want || slot.Counts.Unsure != 1 || slot.Counts.CouldNotRun != 1 {
		t.Errorf("%+v, want the exposure %+v", slot, want)
	}
}
