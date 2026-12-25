package triage

import (
	"context"
	"fmt"

	"github.com/yezz123/mendwire/internal/redact"
	"github.com/yezz123/mendwire/internal/report"
	"github.com/yezz123/mendwire/internal/traces"
)

// SecondCodeQuestion is a question about places in the code, with the answers that
// somebody else gave.
type SecondCodeQuestion struct {
	CodeQuestion
	Answers []CodeClaim
}

// CodeClaim is an answer about a place that passed the checks.
type CodeClaim struct {
	Place  int
	Answer CodeVerdict
	Reason string
	Proof  []Proof `json:",omitempty"`
}

// CodeDoubter asks an agent to prove the answers of another one wrong, as a Doubter
// does about vulnerabilities.
type CodeDoubter interface {
	DoubtCode(ctx context.Context, dir string, question SecondCodeQuestion, budgetUSD float64) (CodeReply, error)
}

// second asks about the answers to a question.
func (r CodeRequest) second(claimed []*place) SecondCodeQuestion {
	question := SecondCodeQuestion{CodeQuestion: r.question(claimed)}
	question.Refused = nil // that was between Mendwire and the first agent
	for i, item := range claimed {
		question.Answers = append(question.Answers, CodeClaim{i + 1, item.judgement.Verdict, item.judgement.Reason, item.judgement.Proof})
	}
	return question
}

// lookAgain lets a second agent doubt each "harmless". The other answers get no second
// look: when they are wrong, a person loses some time, but a wrong "harmless" hides an
// attack. Whatever goes wrong here, the answers stay, as in Triager.lookAgain.
func (j *Judge) lookAgain(ctx context.Context, project *Project, request CodeRequest, answered []*place, budget float64, span *traces.Span) (cost float64) {
	if j.Doubter == nil {
		return 0
	}
	var claimed []*place
	for _, item := range answered {
		if item.judgement != nil && item.judgement.Verdict == Harmless {
			item.judgement.Second = &Second{} // until somebody has looked
			claimed = append(claimed, item)
		}
	}
	if len(claimed) == 0 || budget < LeastBudget || ctx.Err() != nil {
		return 0
	}
	reply, err := j.Doubter.DoubtCode(ctx, request.Dir, request.second(claimed), budget)
	cost = reply.CostUSD
	claimed[0].notes = append(claimed[0].notes, reply.Notes...)
	if err != nil {
		return cost // each answer says that nobody looked, and the journal why
	}
	var disputed []*place
	for i, item := range claimed {
		if j.objects(project, item, i+1, reply, span) {
			disputed = append(disputed, item)
		}
	}
	if len(disputed) == 0 {
		return cost
	}
	var last *CodeReply // without it, the first answers are the last word
	if budget-cost >= LeastBudget && ctx.Err() == nil {
		question := request.question(disputed)
		question.Models = from(j.Models, disputed[0].judgement.Model)
		reply, err := j.Asker.AskAboutCode(ctx, request.Dir, question, budget-cost)
		cost += reply.CostUSD
		if err == nil {
			last = &reply
		}
	}
	for i, item := range disputed {
		first := *item.judgement
		if last != nil {
			if judgement, err := j.checked(project, item, i+1, *last, span); err == nil {
				item.judgement = &judgement
			}
		}
		item.settle(first)
	}
	return cost
}

// objects takes over what the second agent says about the place with a number, and
// reports whether it can prove something else.
func (j *Judge) objects(project *Project, item *place, number int, reply CodeReply, span *traces.Span) (proven bool) {
	check := span.Child(traces.Work, fmt.Sprintf("%sthe doubt about place %d", checks, number))
	said, known := reply.Judgements[number]
	if !known {
		check.End(fmt.Errorf("the second agent says nothing about place %d", number))
		return false
	}
	check.Set(traces.Given, said)
	second := &Second{Verdict: Verdict(said.Verdict), Model: reply.Model}
	var err error
	if said.Verdict != item.judgement.Verdict { // to agree needs no proof: the answer has one
		second.Reason = report.Shorten(redact.Text(tidy(said.Reason)), maxReason)
		var held Judgement
		held, err = project.judge(Judgement{Verdict: said.Verdict, Reason: second.Reason, Proof: said.Proof}, item.found)
		if err == nil && said.Verdict != Unclear {
			second.Proof = held.Proof
		}
	}
	if err := second.validate(codeVerdicts...); err != nil { // such as a word that is no answer
		check.End(err)
		return false
	}
	item.judgement.Second = second
	check.Set(traces.CameOut, second)
	check.End(err)
	if len(second.Proof) == 0 {
		return false
	}
	item.refused = dispute(Verdict(item.judgement.Verdict), item.judgement.Reason, item.judgement.Proof, second)
	return true
}

// settle decides after a proven objection to "harmless". The last answer counts, but
// "harmless" never stands against a proof of the opposite, as in Triager.settle.
func (i *place) settle(first Judgement) {
	last, second := i.judgement, *first.Second
	switch {
	case Verdict(last.Verdict) == second.Verdict:
		second = Second{Verdict: second.Verdict, Model: second.Model, Before: Verdict(first.Verdict), Reason: first.Reason, Proof: first.Proof}
	case last.Verdict == Harmless:
		last.Verdict = Unclear
		last.Reason = report.Shorten("Two agents do not agree, and each has a proof. One says that this is harmless: "+last.Reason, maxReason)
	default:
		second.Before = Verdict(first.Verdict)
	}
	last.Second = &second
}
