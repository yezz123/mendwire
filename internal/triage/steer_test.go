package triage

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/gittest"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/steer"
)

// proven is an answer that holds in the checkout of the tests.
func proven(question Question) Reply {
	reply := Reply{CostUSD: 0.2}
	for _, vulnerability := range question.Vulnerabilities {
		answer := good(question, vulnerability.ID)
		answer.Vulnerability = vulnerability.ID
		reply.Answers = append(reply.Answers, answer)
	}
	return reply
}

func TestAQuestionWithoutAYesLeavesItsMoneyToOthers(t *testing.T) {
	t.Parallel()
	now := time.Now()
	asker := &fakeAsker{answer: good, cost: 0.2}
	target := triager(asker, nil, &now)
	target.Budget, target.Steer = NewBudget(1), steer.New(false)
	target.Steer.AskFirst(steer.Rules{Kinds: []steer.Kind{steer.Question}, Approved: []string{"question:acme/web:second"}})
	result, err := target.Run(t.Context(), Request{Repository: "acme/web", Dir: checkout(t), Findings: []model.Finding{finding("first", "CVE-1"), finding("second", "CVE-2")}})
	if err != nil || len(asker.asked) != 1 || asker.asked[0].Package != "second" || asker.budget[0] != 1 {
		t.Fatalf("asked %+v with %v, %v", asker.asked, asker.budget, err)
	}
	if len(result.Answers) != 1 || result.Waiting != 1 || len(result.Problems) != 0 {
		t.Errorf("%+v", result)
	}
	if out := result.Outcomes[0]; out.State != NotAsked || !strings.Contains(out.Problem, "needs the yes of a person") {
		t.Errorf("the first one: %+v", out)
	}
	if held := target.Steer.Held(); len(held) != 1 || held[0].Subject != "first" || held[0].MostUSD != 1 {
		t.Errorf("held: %+v", held)
	}
}

func TestAQuestionWaitsForAPersonWhileOthersWork(t *testing.T) {
	t.Parallel()
	now, control := time.Now(), steer.New(true)
	control.AskFirst(steer.Rules{Kinds: []steer.Kind{steer.Question}, Wait: time.Minute, Approved: []string{"question:acme/web:second"}})
	var order []string
	target := triager(askerFunc(func(question Question, _ float64) (Reply, error) {
		order = append(order, question.Package)
		for question.Package == "second" { // the other one waits until somebody says yes
			if jobs := control.Jobs(); len(jobs) == 1 && jobs[0].State == steer.Waiting {
				if jobs[0].Subject != "first" || !control.Answer(jobs[0].ID, true) {
					t.Errorf("jobs: %+v", jobs)
				}
				break
			}
			time.Sleep(time.Millisecond)
		}
		return proven(question), nil
	}), nil, &now)
	target.Steer = control
	result, err := target.Run(t.Context(), Request{Repository: "acme/web", Dir: checkout(t), Findings: []model.Finding{finding("first", "CVE-1"), finding("second", "CVE-2")}})
	if err != nil || len(result.Answers) != 2 || len(control.Held()) != 0 {
		t.Errorf("%+v, %v, held %+v", result, err, control.Held())
	}
	slices.Sort(order)
	if !slices.Equal(order, []string{"first", "second"}) {
		t.Errorf("asked: %q", order)
	}
}

func TestAStoppedQuestionRests(t *testing.T) {
	t.Parallel()
	now, asked := time.Now(), []string{}
	stopped := fmt.Errorf("the agent: %w", steer.ErrStopped)
	target := triager(askerFunc(func(question Question, _ float64) (Reply, error) {
		if question.Package == "first" {
			asked = append(asked, question.Package)
			return Reply{CostUSD: 0.3}, stopped
		}
		return proven(question), nil
	}), &fakeMemory{saved: map[string]Answer{}}, &now)
	target.Budget = NewBudget(1.5) // the second one gets less than the full amount
	request := Request{Repository: "acme/web", Dir: checkout(t), Findings: []model.Finding{finding("first", "CVE-1"), finding("second", "CVE-2")}}
	for i, wait := range []time.Duration{24 * time.Hour, maxAgeNotSure, 0} {
		result, err := target.Run(t.Context(), request)
		if err != nil || len(result.Answers) != 1 || result.Waiting != 1 || len(result.Problems) != 1 {
			t.Errorf("run %d: %+v, %v", i+1, result, err)
		}
		if want := []int{1, 1, 2}[i]; len(asked) != want {
			t.Errorf("run %d: the stopped question was asked %d times, want %d", i+1, len(asked), want)
		}
		if i == 0 && (result.Outcomes[0].State != Unfinished || !strings.Contains(result.Problems[0], "a person stopped the agent")) {
			t.Errorf("run 1: %+v, %q", result.Outcomes[0], result.Problems)
		}
		now = now.Add(wait)
	}
}

// The first agent answers about one of two, and a person stops it at its second try.
func TestNobodyLooksAgainAfterAPersonStoppedTheAgent(t *testing.T) {
	t.Parallel()
	now, asked := time.Now(), 0
	doubter := &fakeDoubter{answer: func(Claim) Answer { return Answer{} }}
	target := triager(askerFunc(func(question Question, _ float64) (Reply, error) {
		if asked++; asked == 2 {
			return Reply{}, steer.ErrStopped
		}
		reply := proven(question)
		reply.Answers = reply.Answers[:1]
		return reply, nil
	}), nil, &now)
	target.Doubter = doubter
	findings := []model.Finding{finding("first", "CVE-1"), finding("first", "CVE-2")}
	result, err := target.Run(t.Context(), Request{Repository: "acme/web", Dir: checkout(t), Findings: findings})
	if err != nil || asked != 2 || len(result.Answers) != 1 || result.Answers[0].Second == nil || len(doubter.asked) != 0 {
		t.Errorf("%+v, %v after %d questions, and %d to the second agent", result, err, asked, len(doubter.asked))
	}

	request := shopWithExport(t)
	request.Found = append(request.Found, inShop("a", 5, model.SeverityHigh))
	second := &fakeCodeDoubter{says: codeIsReal}
	judge := &Judge{Asker: &stoppedLater{}, Doubter: second, Budget: NewBudget(1), Now: time.Now}
	if judged, err := judge.Run(t.Context(), request); err != nil || len(judged.Judgements) != 1 || judged.Judgements[0].Second == nil || len(second.asked) != 0 {
		t.Errorf("%+v, %v, and %d questions to the second agent", judged, err, len(second.asked))
	}
}

// stoppedLater answers about line 10 of the shop. A person stops it when it is asked
// about the rest.
type stoppedLater struct{ asked int }

func (s *stoppedLater) AskAboutCode(_ context.Context, _ string, question CodeQuestion, _ float64) (CodeReply, error) {
	if s.asked++; s.asked == 2 {
		return CodeReply{}, steer.ErrStopped
	}
	reply := CodeReply{Judgements: map[int]Judgement{}}
	for _, place := range question.Places {
		if place.Line == 10 {
			reply.Judgements[place.Number] = codeIsHarmless
		}
	}
	return reply, nil
}

func TestAPersonSteersWhatIsAskedAboutCode(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	gittest.Write(t, dir, "shop.py", shop)
	request := CodeRequest{Repository: "acme/web", Dir: dir, Found: []model.Weakness{inShop("a", 5, model.SeverityHigh)}}
	asker := &fakeJudge{answer: map[string]Judgement{"opengrep/a": proves(Real, 4, "number = request.args")}}
	run := func(approved ...string) (Judged, *steer.Control) {
		t.Helper()
		control := steer.New(false)
		control.AskFirst(steer.Rules{Kinds: []steer.Kind{steer.Code}, Approved: approved})
		result, err := (&Judge{Asker: asker, Budget: NewBudget(1), Now: time.Now, Steer: control}).Run(t.Context(), request)
		if err != nil {
			t.Fatal(err)
		}
		return result, control
	}
	if result, control := run(); len(asker.asked) != 0 || result.Waiting != 1 || len(control.Held()) != 1 || control.Held()[0].Approval() != "code:acme/web:shop.py" {
		t.Errorf("without a yes: %+v, held %+v", result, control.Held())
	}
	if result, control := run("code:acme/web:shop.py"); len(asker.asked) != 1 || len(result.Judgements) != 1 || len(control.Held()) != 0 {
		t.Errorf("with a yes: %+v, held %+v", result, control.Held())
	}

	memory := judgements{}
	stuck := &fakeJudge{cost: 0.1, err: steer.ErrStopped}
	for range 2 {
		result, err := (&Judge{Asker: stuck, Budget: NewBudget(10), Memory: memory, Now: time.Now}).Run(t.Context(), request)
		if err != nil || result.Waiting != 1 || len(stuck.asked) != 1 {
			t.Errorf("stopped: %+v, %v after %d questions", result, err, len(stuck.asked))
		}
	}
}
