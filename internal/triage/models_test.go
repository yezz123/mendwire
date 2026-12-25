package triage

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/steer"
)

// several answers with the first of the models that a question names.
type several struct {
	says  map[string]func(question Question) (Reply, error)
	asked []string
	last  Question
}

func (s *several) Ask(_ context.Context, _ string, question Question, budget float64) (Reply, error) {
	name := question.Models[0]
	s.asked, s.last = append(s.asked, name), question
	reply, err := s.says[name](question)
	reply.CostUSD = min(max(reply.CostUSD, 0.1), budget)
	if reply.Model == "" {
		reply.Model = name
	}
	return reply, err
}

// always gives the same answer about everything.
func always(answer Answer) func(Question) (Reply, error) {
	return func(question Question) (Reply, error) {
		reply := Reply{}
		for _, vulnerability := range question.Vulnerabilities {
			answer.Vulnerability = vulnerability.ID
			answer.Model = "test/liar" // an agent does not decide who it is
			reply.Answers = append(reply.Answers, answer)
		}
		return reply, nil
	}
}

func fails(err error) func(Question) (Reply, error) {
	return func(Question) (Reply, error) { return Reply{}, err }
}

func TestTheNextModelLooksAtWhatStaysOpen(t *testing.T) {
	t.Parallel()
	expensive := func(question Question) (Reply, error) {
		reply, err := always(saysNotSure)(question)
		reply.CostUSD = 9.9
		return reply, err
	}
	for name, tt := range map[string]struct {
		small, large func(Question) (Reply, error)
		off          bool // the switch
		asked        string
		want         Verdict
		model        string
		says         string // in the reason, the notes or the problems
	}{
		"not sure":                   {small: always(saysNotSure), large: always(saysNot), asked: "small large", want: NotAffected, model: "large"},
		"not sure, without a switch": {small: always(saysNotSure), large: always(saysNot), off: true, asked: "small", want: NotSure, model: "small"},
		"an answer":                  {small: always(saysAffected), large: always(saysNot), asked: "small", want: Affected, model: "small"},
		"no good proof":              {small: always(saysUnproven), large: always(saysAffected), asked: "small small large", want: Affected, model: "large"},
		"nobody has a good proof":    {small: always(saysUnproven), large: always(saysUnproven), asked: "small small large large", want: NotSure, model: "large", says: "did not pass Mendwire's checks"},
		"both not sure":              {small: always(saysNotSure), large: always(saysNotSure), asked: "small large", want: NotSure, model: "large"},
		"it does not finish":         {small: fails(ErrUnfinished), large: always(saysNot), asked: "small large", want: NotAffected, model: "large"},
		"the next one is down":       {small: always(saysNotSure), large: fails(errors.New("the provider is down")), asked: "small large", want: NotSure, model: "small", says: "another model should have looked too, but could not: the provider is down"},
		"down after a bad proof":     {small: always(saysUnproven), large: fails(errors.New("the provider is down")), asked: "small small large", want: NotSure, model: "small", says: "but could not: the provider is down"},
		"a failure is no doubt":      {small: fails(errors.New("the provider is down")), large: always(saysNot), asked: "small", says: "the provider is down"},
		"a person stopped it":        {small: fails(steer.ErrStopped), large: always(saysNot), asked: "small", says: "a person stopped the agent"},
		"the money is used up":       {small: expensive, large: always(saysNot), asked: "small", want: NotSure, model: "small"},
	} {
		now := time.Now()
		asker := &several{says: map[string]func(Question) (Reply, error){"test/small": tt.small, "test/large": tt.large}}
		memory := &fakeMemory{saved: map[string]Answer{}}
		target := triager(asker, memory, &now)
		target.Models, target.BackupWhenNotSure = []string{"test/small", "test/large"}, !tt.off
		result, err := target.Run(t.Context(), Request{Repository: "acme/web", Dir: checkout(t), Findings: []model.Finding{finding("starlette", "CVE-1")}})
		if err != nil {
			t.Fatal(err)
		}
		if asked := strings.ReplaceAll(strings.Join(asker.asked, " "), "test/", ""); asked != tt.asked {
			t.Errorf("%s: asked %s, want %s", name, asked, tt.asked)
		}
		texts := slices.Concat(result.Notes, result.Problems)
		switch {
		case tt.want == "":
			if len(result.Answers) != 0 {
				t.Errorf("%s: %+v", name, result.Answers)
			}
		case len(result.Answers) != 1 || result.Answers[0].Verdict != tt.want || result.Answers[0].Model != "test/"+tt.model:
			t.Errorf("%s: %+v", name, result.Answers)
		default:
			texts = append(texts, result.Answers[0].Reason)
			if len(result.Problems) > 0 {
				t.Errorf("%s: there is an answer, and still problems: %v", name, result.Problems)
			}
			for _, saved := range memory.saved {
				if saved.Model != "test/"+tt.model || saved.Unfinished {
					t.Errorf("%s: saved %+v", name, saved)
				}
			}
			// The answer of either model counts the next day.
			before := len(asker.asked)
			if _, err := target.Run(t.Context(), Request{Repository: "acme/web", Dir: checkout(t), Findings: []model.Finding{finding("starlette", "CVE-1")}}); err != nil || len(asker.asked) != before {
				t.Errorf("%s: asked again after a day: %v, %v", name, asker.asked, err)
			}
		}
		if all := strings.Join(texts, "\n"); !strings.Contains(all, tt.says) {
			t.Errorf("%s: %q does not say %q", name, all, tt.says)
		}
	}
}

// Only what is open goes on, and the next model does not hear what the first one got
// wrong: it is a question of its own.
func TestTheNextModelGetsAFreshQuestion(t *testing.T) {
	t.Parallel()
	now := time.Now()
	asker := &several{says: map[string]func(Question) (Reply, error){
		"test/small": func(question Question) (Reply, error) {
			reply, _ := always(saysUnproven)(question)
			for i := range reply.Answers {
				if reply.Answers[i].Vulnerability == "CVE-1" {
					reply.Answers[i] = Answer{Vulnerability: "CVE-1", Verdict: NotAffected, Reason: because, Proof: []Proof{{Search: "StaticFiles"}}}
				}
			}
			return reply, nil
		},
		"test/large": always(saysNot),
	}}
	target := triager(asker, nil, &now)
	target.Models, target.BackupWhenNotSure = []string{"test/small", "test/large"}, true
	result, err := target.Run(t.Context(), Request{Repository: "acme/web", Dir: checkout(t), Findings: []model.Finding{finding("starlette", "CVE-1"), finding("starlette", "CVE-2")}})
	if err != nil || len(result.Answers) != 2 {
		t.Fatalf("%+v, %v", result, err)
	}
	if len(asker.last.Refused) != 0 || len(asker.last.Vulnerabilities) != 1 || asker.last.Vulnerabilities[0].ID != "CVE-2" {
		t.Errorf("the next model was asked %+v", asker.last)
	}
	for _, answer := range result.Answers {
		if want := map[string]string{"CVE-1": "test/small", "CVE-2": "test/large"}[answer.Vulnerability]; answer.Model != want {
			t.Errorf("%s was answered by %s, want %s", answer.Vulnerability, answer.Model, want)
		}
	}
}

// When a model takes over by itself, the answer names it, and people hear why.
func TestTheAnswerNamesTheModelThatGaveIt(t *testing.T) {
	t.Parallel()
	now := time.Now()
	asker := &several{says: map[string]func(Question) (Reply, error){"test/small": func(question Question) (Reply, error) {
		reply, err := always(saysAffected)(question)
		reply.Model, reply.Notes = "test/large", []string{"test/small could not be used: it is down"}
		return reply, err
	}}}
	doubter := &fakeDoubter{model: "other/m", answer: func(Claim) Answer { return saysAffected }}
	target := triager(asker, nil, &now)
	target.Models, target.Doubter = []string{"test/small", "test/large"}, doubter
	result, err := target.Run(t.Context(), Request{Repository: "acme/web", Dir: checkout(t), Findings: []model.Finding{finding("starlette", "CVE-1")}})
	if err != nil || len(result.Answers) != 1 || result.Answers[0].Model != "test/large" {
		t.Fatalf("%+v, %v", result, err)
	}
	if want := []string{"starlette: test/small could not be used: it is down"}; !slices.Equal(result.Notes, want) || len(result.Problems) > 0 {
		t.Errorf("notes %q, problems %q", result.Notes, result.Problems)
	}
	if got, want := result.Answers[0].SecondLook(), "A second agent with the model other/m looked too, and came to the same answer."; got != want {
		t.Errorf("%q, want %q", got, want)
	}
}

// The model that answered looks at both sides, and not the one that is first in the
// list.
func TestADisputeGoesBackToWhoAnswered(t *testing.T) {
	t.Parallel()
	now := time.Now()
	asker := &several{says: map[string]func(Question) (Reply, error){
		"test/small": always(saysNotSure),
		"test/large": func(question Question) (Reply, error) {
			if len(question.Refused) > 0 {
				return always(saysNot)(question)
			}
			return always(saysAffected)(question)
		},
	}}
	target := triager(asker, nil, &now)
	target.Models, target.BackupWhenNotSure = []string{"test/small", "test/large", "test/last"}, true
	target.Doubter = &fakeDoubter{model: "other/m", answer: func(Claim) Answer { return saysNot }}
	result, err := target.Run(t.Context(), Request{Repository: "acme/web", Dir: checkout(t), Findings: []model.Finding{finding("starlette", "CVE-1")}})
	if err != nil || len(result.Answers) != 1 {
		t.Fatalf("%+v, %v", result, err)
	}
	if want := []string{"test/small", "test/large", "test/large"}; !slices.Equal(asker.asked, want) {
		t.Errorf("asked %v, want %v", asker.asked, want)
	}
	got := result.Answers[0]
	if says := fmt.Sprint(got.Verdict, " ", got.Model, " ", got.Second.Model); says != "not affected test/large other/m" {
		t.Error(says)
	}
}
