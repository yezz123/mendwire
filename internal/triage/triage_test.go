package triage

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/httpx"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/scan"
	"github.com/yezz123/mendwire/internal/traces"
	"github.com/yezz123/mendwire/internal/traces/tracestest"
)

type fakeAsker struct {
	mu     sync.Mutex
	asked  []Question
	budget []float64
	answer func(question Question, id string) Answer
	cost   float64
	err    error
}

func (f *fakeAsker) Ask(_ context.Context, _ string, question Question, budget float64) (Reply, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked, f.budget = append(f.asked, question), append(f.budget, budget)
	reply := Reply{CostUSD: min(f.cost, budget)}
	if len(question.Models) > 0 {
		reply.Model = question.Models[0]
	}
	if f.err != nil {
		return reply, f.err
	}
	for _, vulnerability := range question.Vulnerabilities {
		answer := f.answer(question, vulnerability.ID)
		answer.Vulnerability = vulnerability.ID
		reply.Answers = append(reply.Answers, answer)
	}
	return reply, nil
}

type fakeMemory struct {
	mu    sync.Mutex
	saved map[string]Answer
}

func (f *fakeMemory) Answer(key string) (Answer, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	answer, ok := f.saved[key]
	return answer, ok
}

func (f *fakeMemory) SaveAnswer(key string, answer Answer) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.saved[key] = answer
}

func finding(name, id string) model.Finding {
	return model.Finding{
		Component: model.Component{Kind: model.KindPackage, Ecosystem: "PyPI", Name: name, Version: "1.0", Path: "uv.lock"},
		Advisory:  model.Advisory{ID: id, Summary: "Paths in StaticFiles are not checked", Severity: model.SeverityHigh},
	}
}

// good is an answer that holds. The agent does not decide whether it is one.
func good(Question, string) Answer {
	return Answer{Verdict: NotAffected, Reason: "The project never   uses\nStaticFiles.", Proof: []Proof{{Search: "StaticFiles"}}, Unfinished: true}
}

func triager(asker Asker, memory Memory, now *time.Time) *Triager {
	return &Triager{Asker: asker, Budget: NewBudget(10), Memory: memory, Now: func() time.Time { return *now }}
}

func TestAnswersAreRememberedWhileTheyHold(t *testing.T) {
	t.Parallel()
	dir := checkout(t)
	now := time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC)
	asker, memory := &fakeAsker{answer: good, cost: 0.1}, &fakeMemory{saved: map[string]Answer{}}
	target := triager(asker, memory, &now)
	details := "first text"
	target.Details = func(context.Context, model.Advisory) (string, error) { return details, nil }
	request := Request{Repository: "acme/web", Dir: dir, Findings: []model.Finding{finding("starlette", "CVE-1")}}
	step := func(name string, questions int) {
		t.Helper()
		result, err := target.Run(context.Background(), request)
		if err != nil || len(result.Answers) != 1 || result.Answers[0].Verdict != NotAffected || result.Answers[0].Reason != "The project never uses StaticFiles." {
			t.Fatalf("%s: %+v, %v", name, result, err)
		}
		if len(asker.asked) != questions {
			t.Fatalf("%s: %d questions so far, want %d", name, len(asker.asked), questions)
		}
	}
	step("first", 1)
	step("the same day", 1)
	details = "the advisory says more now"
	step("a new advisory text", 2)
	request.Findings[0].Component.Version = "1.1"
	step("a new version", 3)
	now = now.Add(MaxAge)
	step("a month later", 4)
	request.Report = "a person asks"
	step("a report", 5)
	request.Report = ""
	step("after the report", 5)
	target.Models = []string{"llmgateway/other"}
	step("another model", 6)
	step("the same model", 6)

	// Now the project starts to use it: the proof breaks, so the agent has to
	// look again, and its old answer no longer passes.
	if err := os.WriteFile(filepath.Join(dir, "app", "files.py"), []byte("app.mount(StaticFiles())\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := target.Run(context.Background(), request)
	if err != nil || len(asker.asked) != 8 || result.Answers[0].Model != "llmgateway/other" || result.Answers[0].Verdict != NotSure || !strings.Contains(result.Answers[0].Reason, "does find something, in app/files.py") {
		t.Fatalf("after the code changed: %d questions, %+v, %v", len(asker.asked), result, err)
	}
	if got := asker.asked[7].Refused; len(got) != 1 || !strings.Contains(got[0], "CVE-1: the search") {
		t.Errorf("the second attempt did not say what was wrong: %q", got)
	}
}

// Without the full text, nothing can check a saved answer that rests on it. It
// counts again when the text is back, and nobody pays for a question.
func TestAFailedDownloadAsksNobody(t *testing.T) {
	t.Parallel()
	const text = "Only a mount with follow_symlink=True is affected."
	now, dir := time.Now(), checkout(t)
	asker := &fakeAsker{answer: func(question Question, _ string) Answer {
		search := "StaticFiles" // from the summary
		if question.Vulnerabilities[0].Details != "" {
			search = "follow_symlink"
		}
		return Answer{Verdict: NotAffected, Reason: reason, Proof: []Proof{{Search: search}}}
	}}
	target := triager(asker, &fakeMemory{saved: map[string]Answer{}}, &now)
	request := Request{Repository: "acme/web", Dir: dir, Findings: []model.Finding{finding("starlette", "CVE-1")}}
	for _, step := range []struct {
		name           string
		loads          bool
		version, notes string
		asked          int // questions so far
		waits          bool
	}{
		{"the first day", true, "1.0", "", 1, false},
		{"it fails", false, "1.0", "", 1, true},
		{"it loads again", true, "1.0", "", 1, false},
		{"it fails, and the version is new", false, "1.1", "", 2, false},
		{"it fails again", false, "1.1", "", 2, false},
		{"it fails, and there are notes", false, "1.1", "Our staff only.", 3, false},
		{"at last it loads", true, "1.1", "Our staff only.", 4, false},
		{"and fails", false, "1.1", "Our staff only.", 4, true},
	} {
		target.Details = func(context.Context, model.Advisory) (string, error) {
			if !step.loads {
				return "", errors.New("rate limit")
			}
			return text, nil
		}
		request.Findings[0].Component.Version, request.Notes = step.version, step.notes
		result, err := target.Run(t.Context(), request)
		if err != nil || len(asker.asked) != step.asked {
			t.Errorf("%s: %d questions so far, want %d, %v", step.name, len(asker.asked), step.asked, err)
		}
		waits := len(result.Answers) == 0 && result.Waiting == 1 && strings.Join(result.Problems, "\n") ==
			"starlette: the full text of the advisory could not be loaded, so nothing can check the saved answer"
		answered := len(result.Answers) == 1 && result.Answers[0].Verdict == NotAffected && result.Waiting == 0 && len(result.Problems) == 0
		if waits != step.waits || answered == step.waits {
			t.Errorf("%s: %+v", step.name, result)
		}
	}
}

// When a person asks, the agent looks again. That must not cost the project a
// proven answer, when the agent has nothing better to say.
func TestAProvenAnswerStays(t *testing.T) {
	t.Parallel()
	const unproven = "starlette: the agent could not prove its new answer, so what was known before stays"
	for name, tt := range map[string]struct {
		err     error // of the agent when the person asks; nil is an answer with a wrong proof
		text    bool  // whether the full text of the advisory loads on that day
		stays   bool  // whether that day has an answer
		problem string
	}{
		"the agent does not finish":                {ErrUnfinished, true, true, "starlette: " + ErrUnfinished.Error()},
		"the agent cannot prove its answer":        {nil, true, true, unproven},
		"it does not finish, and the text is gone": {ErrUnfinished, false, false, "starlette: " + ErrUnfinished.Error()},
		"it cannot prove it, and the text is gone": {nil, false, false, unproven},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			now := time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC)
			proven := Answer{Verdict: Affected, Reach: ReachEasy, Reason: reason, Proof: []Proof{{File: "app/policy.py", Line: 4, Text: "request.url.path"}}}
			if !tt.text {
				proven.Verdict, proven.Proof = NotAffected, []Proof{{Search: "follow_symlink"}} // only the full text names it
			}
			asker := &fakeAsker{answer: func(Question, string) Answer { return proven }}
			target := triager(asker, &fakeMemory{saved: map[string]Answer{}}, &now)
			loads := true
			target.Details = func(context.Context, model.Advisory) (string, error) {
				if !loads {
					return "", errors.New("rate limit")
				}
				return "More about follow_symlink.", nil
			}
			request := Request{Repository: "acme/web", Dir: checkout(t), Findings: []model.Finding{finding("starlette", "CVE-1")}}
			run := func() Result {
				t.Helper()
				result, err := target.Run(t.Context(), request)
				if err != nil {
					t.Fatal(err)
				}
				return result
			}
			first := run()

			now = now.Add(24 * time.Hour)
			request.Report, loads, asker.err = "Is this urgent?", tt.text, tt.err
			asker.answer = func(Question, string) Answer { return Answer{Verdict: Affected, Reason: reason} }
			got := run()
			if stays := len(got.Answers) == 1 && reflect.DeepEqual(got.Answers, first.Answers); stays != tt.stays || !slices.Equal(got.Problems, []string{tt.problem}) {
				t.Errorf("when a person asks: %+v, want %+v", got, first.Answers)
			}

			request.Report, loads = "", true
			questions := len(asker.asked)
			if got := run(); !reflect.DeepEqual(got.Answers, first.Answers) || len(asker.asked) != questions {
				t.Errorf("the next run: %d questions, %+v, want %+v", len(asker.asked)-questions, got, first.Answers)
			}
		})
	}
}

func TestOneRetryFixesAnAnswer(t *testing.T) {
	t.Parallel()
	now := time.Now()
	asker := &fakeAsker{cost: 0.2, answer: func(question Question, id string) Answer {
		if id == "CVE-2" && question.Refused == nil {
			return Answer{Verdict: Affected, Reason: reason}
		}
		return good(question, id)
	}}
	result, err := triager(asker, nil, &now).Run(context.Background(), Request{
		Dir: checkout(t), Findings: []model.Finding{finding("starlette", "CVE-1"), finding("starlette", "CVE-2")},
	})
	if err != nil || len(result.Answers) != 2 || result.Answers[1].Verdict != NotAffected || result.CostUSD != 0.4 {
		t.Fatalf("%+v, %v", result, err)
	}
	if second := asker.asked[1].Vulnerabilities; len(second) != 1 || second[0].ID != "CVE-2" {
		t.Errorf("the second attempt asked about %+v", second)
	}
}

func TestQuestionsAreGroupedAndDevelopmentIsLeftOut(t *testing.T) {
	t.Parallel()
	now := time.Now()
	var findings []model.Finding
	for i := range perQuestion + 1 {
		findings = append(findings, finding("starlette", fmt.Sprintf("CVE-%d", i)))
	}
	other := finding("starlette", "CVE-0")
	other.Component.Path, other.Component.Version = "examples/uv.lock", "0.9"
	tool, attacked := finding("pillow", "CVE-90"), finding("filelock", "CVE-91")
	tool.Component.Scope, attacked.Component.Scope = model.ScopeDevelopment, model.ScopeDevelopment
	attacked.Advisory.Exploited = &model.Exploited{}
	findings = append(findings, other, tool, attacked)

	asker := &fakeAsker{answer: good}
	result, err := triager(asker, nil, &now).Run(context.Background(), Request{Dir: checkout(t), Findings: findings})
	if err != nil || len(result.Answers) != perQuestion+2 || len(asker.asked) != 3 {
		t.Fatalf("%d answers, %d questions, %v", len(result.Answers), len(asker.asked), err)
	}
	if result.Answers[0].Vulnerability != "CVE-91" {
		t.Errorf("the attacked one is not first: %+v", result.Answers[0])
	}
	for _, answer := range result.Answers {
		if answer.Vulnerability == "CVE-0" && strings.Join(answer.Versions, " ") != "0.9 1.0" {
			t.Errorf("versions = %v", answer.Versions)
		}
	}
}

func TestAQuestionHoldsWhatIsKnown(t *testing.T) {
	t.Parallel()
	now := time.Now()
	asker := &fakeAsker{answer: good}
	target := triager(asker, &fakeMemory{saved: map[string]Answer{}}, &now)
	target.Details = func(_ context.Context, advisory model.Advisory) (string, error) {
		return "More about " + advisory.ID, nil
	}
	request := Request{Repository: "acme/web", Dir: checkout(t), Findings: []model.Finding{finding("starlette", "CVE-1"), finding("pillow", "CVE-2")}}
	if _, err := target.Run(t.Context(), request); err != nil || len(asker.asked) != 2 {
		t.Fatalf("%d questions, %v", len(asker.asked), err)
	}

	next := finding("starlette", "CVE-3")
	next.Advisory.Exploited, next.FixedVersion = &model.Exploited{}, "1.2"
	example := next
	example.Component.Version, example.Component.Path, example.Component.Scope = "0.9", "examples/uv.lock", model.ScopeDevelopment
	request.Findings = append(request.Findings, finding("starlette", "CVE-4"), next, example)
	if _, err := target.Run(t.Context(), request); err != nil || len(asker.asked) != 3 {
		t.Fatalf("%d questions, %v", len(asker.asked), err)
	}
	want := Question{
		Repository: "acme/web", Package: "starlette", Ecosystem: "PyPI",
		Uses: []Use{{Version: "1.0", File: "uv.lock"}, {Version: "0.9", File: "examples/uv.lock", Scope: model.ScopeDevelopment}},
		Vulnerabilities: []Vulnerability{
			{ID: "CVE-3", Summary: next.Advisory.Summary, Details: "More about CVE-3", OfficialRating: "high", FixedIn: "1.2", UsedByAttackers: true},
			{ID: "CVE-4", Summary: next.Advisory.Summary, Details: "More about CVE-4", OfficialRating: "high"},
		},
		Earlier: []Earlier{{"CVE-1", string(NotAffected), "The project never uses StaticFiles."}},
	}
	if got := asker.asked[2]; !reflect.DeepEqual(got, want) {
		t.Errorf("asked %+v, want %+v", got, want)
	}
}

func TestBudgetIsForTheWholeRun(t *testing.T) {
	t.Parallel()
	now := time.Now()
	var findings []model.Finding
	for i := range 6 {
		findings = append(findings, finding(fmt.Sprintf("package-%d", i), "CVE-1"))
	}
	run := func(budget, cost float64) (Result, *fakeAsker) {
		t.Helper()
		asker := &fakeAsker{answer: good, cost: cost}
		target := triager(asker, nil, &now)
		target.Budget = NewBudget(budget)
		result, err := target.Run(context.Background(), Request{Dir: checkout(t), Findings: findings})
		if err != nil || len(result.Answers)+result.Waiting != 6 || result.CostUSD > budget+0.001 {
			t.Fatalf("%+v, %v", result, err)
		}
		return result, asker
	}
	if result, asker := run(1.25, 0.6); result.Waiting != 4 || len(asker.asked) != 2 {
		t.Errorf("a small budget: %d waiting after %d questions", result.Waiting, len(asker.asked))
	}
	// Cheap questions all fit, although each of them could cost a dollar.
	if result, _ := run(1.25, 0.1); result.Waiting != 0 {
		t.Errorf("cheap questions: %d waiting", result.Waiting)
	}
}

func TestFailuresLeaveFindingsOpen(t *testing.T) {
	t.Parallel()
	now := time.Now()
	memory := &fakeMemory{saved: map[string]Answer{}}
	asker := &fakeAsker{err: errors.New("overloaded"), cost: 0.05}
	result, err := triager(asker, memory, &now).Run(context.Background(), Request{Dir: checkout(t), Findings: []model.Finding{finding("starlette", "CVE-1")}})
	if err != nil || result.Waiting != 1 || len(result.Answers) != 0 || result.CostUSD != 0.05 || len(result.Problems) != 1 || len(memory.saved) != 0 {
		t.Errorf("%+v, %v, saved %v", result, err, memory.saved)
	}
}

func TestOneCauseIsToldOnce(t *testing.T) {
	t.Parallel()
	now := time.Now()
	for want, packages := range map[string][]string{
		"a: overloaded":                  {"a"},
		"a, b, c: overloaded":            {"c", "a", "b"},
		"a, b, c and 2 more: overloaded": {"e", "a", "d", "c", "b"},
	} {
		request := Request{Dir: checkout(t)}
		for _, name := range packages {
			for i := range perQuestion + 1 { // two questions about each package
				request.Findings = append(request.Findings, finding(name, fmt.Sprintf("CVE-%d", i)))
			}
		}
		request.Findings = append(request.Findings, finding("other", "CVE-1"))
		result, err := triager(askerFunc(func(question Question, _ float64) (Reply, error) {
			if question.Package == "other" {
				return Reply{}, errors.New("cut off")
			}
			return Reply{}, errors.New("overloaded")
		}), nil, &now).Run(t.Context(), request)
		if err != nil || !slices.Equal(result.Problems, []string{want, "other: cut off"}) {
			t.Errorf("%q, %v, want %q", result.Problems, err, want)
		}
	}
}

type askerFunc func(question Question, budget float64) (Reply, error)

func (f askerFunc) Ask(_ context.Context, _ string, question Question, budget float64) (Reply, error) {
	return f(question, budget)
}

// stoppable is an asker that hears when its run is stopped.
type stoppable func(ctx context.Context, question Question) (Reply, error)

func (f stoppable) Ask(ctx context.Context, _ string, question Question, _ float64) (Reply, error) {
	return f(ctx, question)
}

func TestAHopelessQuestionIsNotPaidForEveryDay(t *testing.T) {
	t.Parallel()
	const key = "ghp_abcdefghijklmnopqrstuvwxyz"
	limit := fmt.Errorf("%w: it ran out\nof time with %s%s", ErrUnfinished, key, strings.Repeat(" and more", maxReason))
	refusal := fmt.Errorf("%w: %s", ErrUnfinished, "I cannot help.")
	outage := errors.New("overloaded")
	rests := func(day int) string {
		return fmt.Sprintf("the agent did not finish on 2026-12-%d, so it tries again on 2026-12-%d", day, day+7)
	}
	for name, tt := range map[string]struct {
		budget, cost  float64 // of a run, and of an attempt
		packages      int
		first, second error    // what the attempts end with; nil is an answer with a wrong proof
		want          [4]int   // the questions on the first three days, and a week later
		told          []string // the problem of each question without an answer on the third day
	}{
		"it used all the money it can get":        {10, 1, 1, limit, nil, [4]int{1, 0, 0, 1}, []string{rests(23)}},
		"it used all the money of the run":        {0.5, 0.5, 1, limit, nil, [4]int{1, 0, 0, 1}, []string{rests(23)}},
		"the model refuses":                       {10, 0.1, 1, refusal, nil, [4]int{1, 0, 0, 1}, []string{rests(23)}},
		"another one left less":                   {1.5, 1, 2, limit, nil, [4]int{2, 1, 0, 2}, []string{rests(23), rests(24)}},
		"the second attempt used the rest":        {1, 0.4, 1, nil, limit, [4]int{2, 0, 0, 2}, []string{rests(23)}},
		"no money is left for a second attempt":   {0.5, 0.3, 1, nil, nil, [4]int{1, 0, 0, 1}, nil},
		"another one left no money for a second":  {1.5, 0.7, 2, nil, nil, [4]int{3, 2, 0, 3}, nil},
		"the last one has less, but two attempts": {1.4, 0.15, 4, nil, nil, [4]int{8, 0, 0, 8}, nil},
		"the provider is down":                    {10, 0.1, 1, outage, nil, [4]int{1, 1, 1, 1}, []string{"overloaded"}},
		"the provider goes down":                  {10, 0.1, 1, nil, outage, [4]int{2, 2, 2, 2}, []string{"overloaded"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			now := time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC)
			var mu sync.Mutex
			asked := 0
			target := triager(askerFunc(func(question Question, budget float64) (Reply, error) {
				mu.Lock()
				defer mu.Unlock()
				asked++
				reply, err := Reply{CostUSD: min(tt.cost, budget)}, tt.first
				if question.Refused != nil {
					err = tt.second
				}
				if err == nil {
					reply.Answers = []Answer{{Vulnerability: "CVE-1", Verdict: Affected, Reason: reason, Proof: []Proof{{File: "../" + key}}}}
				}
				return reply, err
			}), &fakeMemory{saved: map[string]Answer{}}, &now)
			request := Request{Repository: "acme/web", Dir: checkout(t)}
			for i := range tt.packages {
				request.Findings = append(request.Findings, finding(fmt.Sprintf("package-%d", i), "CVE-1"))
			}
			for i, pause := range []time.Duration{24 * time.Hour, 24 * time.Hour, maxAgeNotSure, 0} {
				asked = 0
				target.Budget = NewBudget(tt.budget)
				result, err := target.Run(t.Context(), request)
				if err != nil || asked != tt.want[i] {
					t.Errorf("run %d: %d questions, want %d: %+v, %v", i+1, asked, tt.want[i], result, err)
				}
				for _, answer := range result.Answers {
					if answer.Verdict != NotSure || answer.Validate() != nil || !strings.HasSuffix(answer.Reason, "../[removed] is not inside the project.") {
						t.Errorf("run %d: %+v, %v", i+1, answer, answer.Validate())
					}
				}
				var told []string
				for _, problem := range result.Problems {
					_, problem, _ = strings.Cut(problem, ": ") // the package that waits longer can be any
					told = append(told, problem)
				}
				slices.Sort(told)
				if i == 2 && (!slices.Equal(told, tt.told) || result.Waiting != len(tt.told) || len(result.Answers)+result.Waiting != tt.packages) {
					t.Errorf("run %d: %+v, want the problems %q", i+1, result, tt.told)
				}
				now = now.Add(pause)
			}
		})
	}
}

// The clock of a runner can be wrong. Without a check, an answer from next year
// would count until then.
func TestAnAnswerFromTheFutureDoesNotCount(t *testing.T) {
	t.Parallel()
	now := time.Now()
	asker := &fakeAsker{answer: good}
	target := triager(asker, &fakeMemory{saved: map[string]Answer{}}, &now)
	request := Request{Repository: "acme/web", Dir: checkout(t), Findings: []model.Finding{finding("starlette", "CVE-1")}}
	for want := range 2 {
		if _, err := target.Run(t.Context(), request); err != nil || len(asker.asked) != want+1 {
			t.Errorf("%d questions, want %d, %v", len(asker.asked), want+1, err)
		}
		now = now.Add(-time.Hour)
	}
}

func TestAStoppedRunPausesNothing(t *testing.T) {
	t.Parallel()
	now := time.Now()
	memory := &fakeMemory{saved: map[string]Answer{}}
	ctx, stop := context.WithCancel(t.Context())
	target := triager(askerFunc(func(Question, float64) (Reply, error) {
		stop()
		return Reply{}, ErrUnfinished
	}), memory, &now)
	_, err := target.Run(ctx, Request{Dir: checkout(t), Findings: []model.Finding{finding("starlette", "CVE-1")}})
	if !errors.Is(err, context.Canceled) || len(memory.saved) != 0 {
		t.Errorf("%v, saved %v", err, memory.saved)
	}
}

// What was answered before somebody stopped the run is paid for.
func TestAStoppedRunReturnsWhatWasAnswered(t *testing.T) {
	t.Parallel()
	now := time.Now()
	ctx, stop := context.WithCancel(t.Context())
	var early sync.WaitGroup
	early.Add(4)
	budget := NewBudget(10)
	// Each one waits for its own context. That of the test ends a moment before.
	target := triager(stoppable(func(ctx context.Context, question Question) (Reply, error) {
		switch question.Package {
		case "last":
			early.Wait()
			budget.mu.Lock()
			for budget.running > 2 { // until only this one and "waiting" are left
				budget.returned.Wait()
			}
			budget.mu.Unlock()
			stop()
			return Reply{CostUSD: 0.1}, ctx.Err()
		case "waiting":
			early.Done()
			<-ctx.Done()
			return Reply{CostUSD: 0.1}, fmt.Errorf("%w: it was killed", ErrUnfinished)
		case "hard":
			defer early.Done()
			return Reply{CostUSD: 0.1}, ErrUnfinished
		default:
			defer early.Done()
			answer := good(question, "")
			answer.Vulnerability = question.Vulnerabilities[0].ID
			return Reply{Answers: []Answer{answer}, CostUSD: 0.1}, nil
		}
	}), nil, &now)
	target.Budget = budget
	var findings []model.Finding
	for _, name := range []string{"django", "starlette", "hard", "waiting", "last"} {
		findings = append(findings, finding(name, "CVE-1"))
	}
	result, err := target.Run(ctx, Request{Repository: "acme/web", Dir: checkout(t), Findings: findings})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	states := map[string]State{}
	for _, outcome := range result.Outcomes {
		states[outcome.Package] = outcome.State
	}
	want := map[string]State{"django": Answered, "starlette": Answered, "hard": Unfinished, "waiting": NotAsked, "last": Failed}
	if !reflect.DeepEqual(states, want) {
		t.Errorf("the questions ended as %v, want %v", states, want)
	}
	if len(result.Answers) != 2 || result.Waiting != 3 || result.CostUSD < 0.49 || result.CostUSD > 0.51 {
		t.Errorf("%d answers, %d waiting, $%v", len(result.Answers), result.Waiting, result.CostUSD)
	}
}

// The file with saved answers is shared with a job that runs other people's
// code, so an answer in it has to pass the same checks again.
func TestTamperedMemoryIsNotTrusted(t *testing.T) {
	t.Parallel()
	dir := checkout(t)
	now := time.Now()
	memory := &fakeMemory{saved: map[string]Answer{}}
	request := Request{Repository: "acme/web", Dir: dir, Findings: []model.Finding{finding("starlette", "CVE-1")}}
	asker := &fakeAsker{answer: func(Question, string) Answer {
		return Answer{Verdict: Affected, Reach: ReachEasy, Reason: reason, Proof: []Proof{{File: "app/policy.py", Line: 4, Text: "request.url.path"}}}
	}}
	if _, err := triager(asker, memory, &now).Run(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	for key, answer := range memory.saved {
		answer.Verdict, answer.Proof = NotAffected, []Proof{{Search: "starlette"}}
		memory.saved[key] = answer
	}
	result, err := triager(asker, memory, &now).Run(context.Background(), request)
	if err != nil || result.Answers[0].Verdict != Affected || len(asker.asked) != 2 {
		t.Errorf("%+v, %v", result, err)
	}
}

func TestWhatTheTeamKnows(t *testing.T) {
	t.Parallel()
	dir := checkout(t)
	now := time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC)
	asker, memory := &fakeAsker{answer: good}, &fakeMemory{saved: map[string]Answer{}}
	accepted := func(name, id, reason string) scan.Ignored {
		return scan.Ignored{Finding: finding(name, id), Reason: reason}
	}
	run := func(notes string, decisions ...scan.Ignored) Result {
		t.Helper()
		result, err := triager(asker, memory, &now).Run(context.Background(), Request{
			Repository: "acme/web", Dir: dir, Findings: []model.Finding{finding("starlette", "CVE-1")}, Notes: notes, Accepted: decisions,
		})
		if err != nil || len(result.Answers) != 1 {
			t.Fatalf("result = %+v, %v", result, err)
		}
		return result
	}
	notes := "Only our own staff can reach this service. The key is ghp_abcdefghijklmnopqrstuvwxyz."
	other := accepted("other", "CVE-3", "Not about this package.")
	steps := []struct {
		name  string
		run   func()
		asked int
	}{
		{"without notes", func() { run("") }, 1},
		{"with notes", func() { run(notes) }, 2},
		{"the same notes", func() { run(notes) }, 2},
		{"a decision about another package", func() { run(notes, other) }, 2},
		{"a decision about this package", func() { run(notes, other, accepted("starlette", "CVE-2", "Only used in tests.")) }, 3},
		{"other notes", func() { run("Anyone can reach it.") }, 4},
	}
	for _, step := range steps {
		if step.run(); len(asker.asked) != step.asked {
			t.Fatalf("%s: asked %d times, want %d", step.name, len(asker.asked), step.asked)
		}
	}
	question := asker.asked[2]
	if !strings.HasPrefix(question.Notes, "Only our own staff") || strings.Contains(question.Notes, "ghp_") {
		t.Errorf("notes = %q", question.Notes)
	}
	if len(question.Accepted) != 1 || question.Accepted[0] != (Accepted{"CVE-2", "Only used in tests."}) {
		t.Errorf("accepted = %+v", question.Accepted)
	}

	// Notes do not replace a proof.
	asker.answer = func(Question, string) Answer {
		return Answer{Verdict: NotAffected, Reason: "The notes say so.", Proof: []Proof{{File: "app.py", Line: 1, Text: "nobody uses it"}}}
	}
	if got := run("StaticFiles is never used.").Answers[0]; got.Verdict != NotSure {
		t.Errorf("answer = %+v", got)
	}
}

func TestOutcomesSayHowEachQuestionEnded(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		budget  float64
		err     error
		answer  func(Question, string) Answer
		want    State
		problem bool
	}{
		"an accepted answer with a valid proof":                {budget: 5, answer: good, want: Answered},
		"the agent did not finish":                             {budget: 5, err: ErrUnfinished, want: Unfinished, problem: true},
		"the agent did not finish with all the money of a run": {budget: 0.5, err: ErrUnfinished, want: Unfinished, problem: true},
		"nothing was asked":                                    {budget: 0.2, answer: good, want: NotAsked},
		"the agent's program broke down":                       {budget: 5, err: fmt.Errorf("%w: %w", ErrUnfinished, ErrBroken), want: Failed, problem: true},
		"a plain error":                                        {budget: 5, err: errors.New("the provider said no"), want: Failed, problem: true},
		"no valid proof after every attempt": {budget: 5, want: Answered, answer: func(Question, string) Answer {
			return Answer{Verdict: NotAffected, Reason: reason}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			now := time.Now()
			asker := &fakeAsker{answer: tt.answer, err: tt.err, cost: 0.1}
			target := triager(asker, nil, &now)
			target.Budget = NewBudget(tt.budget)
			result, err := target.Run(context.Background(), Request{Repository: "acme/web", Dir: checkout(t), Findings: []model.Finding{finding("starlette", "CVE-1")}})
			if err != nil || len(result.Outcomes) != 1 {
				t.Fatalf("%+v, %v", result, err)
			}
			got := result.Outcomes[0]
			if got.State != tt.want || (got.Problem != "") != tt.problem || got.Vulnerability != "CVE-1" || got.Ecosystem != "PyPI" || got.Package != "starlette" {
				t.Errorf("outcome = %+v, want state %q", got, tt.want)
			}
		})
	}
}

// A question that gets less than the full amount of a run ends in nothing but
// a cost, so it is not counted as asked.
func TestAQuestionWithLessThanTheFullAmountWasNotAsked(t *testing.T) {
	t.Parallel()
	now := time.Now()
	asker := askerFunc(func(question Question, budget float64) (Reply, error) {
		if budget < questionBudget {
			return Reply{}, ErrUnfinished
		}
		answer := good(question, "")
		answer.Vulnerability = question.Vulnerabilities[0].ID
		return Reply{Answers: []Answer{answer}, CostUSD: questionBudget}, nil
	})
	target := triager(asker, nil, &now)
	target.Budget = NewBudget(1.5)
	findings := []model.Finding{finding("starlette", "CVE-1"), finding("django", "CVE-2")}
	result, err := target.Run(context.Background(), Request{Repository: "acme/web", Dir: checkout(t), Findings: findings})
	if err != nil || len(result.Outcomes) != 2 {
		t.Fatalf("%+v, %v", result, err)
	}
	states := []State{result.Outcomes[0].State, result.Outcomes[1].State}
	slices.Sort(states)
	if !slices.Equal(states, []State{Answered, NotAsked}) {
		t.Errorf("states = %v", states)
	}
}

// The limit holds for all that a question needs: a second attempt, the second look,
// and the last word after a dispute.
func TestAPersonSetsWhatAQuestionMayCost(t *testing.T) {
	t.Parallel()
	now := time.Now()
	asker := &fakeAsker{cost: 0.5}
	asker.answer = func(Question, string) Answer {
		return []Answer{saysUnproven, saysNot, saysAffected}[len(asker.asked)-1]
	}
	doubter := &fakeDoubter{cost: 0.5, answer: func(Claim) Answer { return saysAffected }}
	target := triager(asker, nil, &now)
	target.Doubter = doubter
	if err := target.Budget.LimitQuestion(2); err != nil {
		t.Fatal(err)
	}
	result, err := target.Run(t.Context(), Request{Repository: "acme/web", Dir: checkout(t), Findings: []model.Finding{finding("starlette", "CVE-1")}})
	if err != nil || len(result.Answers) != 1 || result.CostUSD != 2 {
		t.Fatalf("%+v, %v", result, err)
	}
	if want := []float64{2, 1.5, 0.5}; !slices.Equal(asker.budget, want) || !slices.Equal(doubter.budget, []float64{1}) {
		t.Errorf("the agents may spend %v and %v", asker.budget, doubter.budget)
	}
	// With less than any question needs, a run would ask nothing and not say why.
	for _, low := range []float64{0, 0.29, -1, math.NaN()} {
		if target.Budget.LimitQuestion(low) == nil {
			t.Errorf("$%v is enough", low)
		}
	}
}

func TestUncheckedAnswersAreTakenAsGiven(t *testing.T) {
	t.Parallel()
	for unchecked, want := range map[bool]State{true: Answered, false: Answered} {
		now := time.Now()
		asker := &fakeAsker{cost: 0.1, answer: func(Question, string) Answer {
			return Answer{Verdict: Affected, Reach: ReachEasy, Reason: reason}
		}}
		target := triager(asker, nil, &now)
		target.Unchecked = unchecked
		result, err := target.Run(context.Background(), Request{Repository: "acme/web", Dir: checkout(t), Findings: []model.Finding{finding("starlette", "CVE-1")}})
		if err != nil || len(result.Outcomes) != 1 || result.Outcomes[0].State != want {
			t.Fatalf("unchecked %v: %+v, %v", unchecked, result, err)
		}
		got := result.Answers[0]
		if kept := got.Verdict == Affected && len(got.Proof) == 0; kept != unchecked {
			t.Errorf("unchecked %v: answer = %+v", unchecked, got)
		}
	}
}

func TestAPersonSeesWhatMendwireRefused(t *testing.T) {
	t.Parallel()
	service := tracestest.Start(t)
	sender, err := traces.Open(service.Getenv("acme/web"), httpx.New("test"), "")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	asker := &fakeAsker{cost: 0.1, answer: func(question Question, id string) Answer {
		if len(question.Refused) == 0 && id == "CVE-2" {
			return Answer{Verdict: Affected, Reason: "The project serves files with it.", Proof: []Proof{{File: "gone.py", Line: 1, Text: "x"}}}
		}
		return good(question, id)
	}}
	request := Request{Repository: "acme/web", Dir: checkout(t), Findings: []model.Finding{finding("starlette", "CVE-1"), finding("starlette", "CVE-2")}}
	if _, err := triager(asker, nil, &now).Run(traces.With(t.Context(), sender), request); err != nil {
		t.Fatal(err)
	}
	if _, err := sender.Close(); err != nil {
		t.Fatal(err)
	}
	want := []string{"question: starlette", "  Mendwire checks CVE-1", "  Mendwire checks CVE-2 ! ", "  Mendwire checks CVE-2", ""}
	lines := strings.Split(service.Tree(), "\n")
	if len(lines) != len(want) || lines[0] != want[0] || lines[1] != want[1] || !strings.HasPrefix(lines[2], want[2]) || !strings.Contains(lines[2], "gone.py") || lines[3] != want[3] {
		t.Errorf("the service shows\n%s", service.Tree())
	}
	for _, span := range service.Spans()[1:] { // a check shows only its own answer
		if given, _ := span.Values[traces.Given].(string); !strings.Contains(given, `"vulnerability":"`+strings.Fields(span.Name)[2]) || strings.Count(given, `"vulnerability"`) != 1 {
			t.Errorf("%s looks at %s", span.Name, given)
		}
	}
	root := service.Spans()[0]
	if given, _ := root.Values[traces.Given].(string); !strings.Contains(given, `"Package":"starlette"`) {
		t.Errorf("%v", root.Values)
	}
	if came, _ := root.Values[traces.CameOut].(string); strings.Count(came, `"not affected"`) != 2 {
		t.Errorf("%v", root.Values)
	}
}
