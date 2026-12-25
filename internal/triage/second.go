package triage

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/yezz123/mendwire/internal/redact"
	"github.com/yezz123/mendwire/internal/report"
	"github.com/yezz123/mendwire/internal/steer"
	"github.com/yezz123/mendwire/internal/traces"
)

// Second is what a second agent says about an answer. It did not give the answer,
// and its job was to prove it wrong.
type Second struct {
	// Verdict is its own answer. It is empty when nobody could look: the money was
	// used up, or the agent failed.
	Verdict Verdict `json:"answer,omitempty"`
	// Model is who looked.
	Model string `json:"model,omitempty"`
	// Before is what the answer was until the second agent proved something else.
	Before Verdict `json:"before,omitempty"`
	// Reason and Proof are the other side: what the second agent has against the
	// answer or, when both agree in the end, what spoke for the answer from before.
	// Mendwire has looked up the proof. Without one, it is a doubt, and changes
	// nothing.
	Reason string  `json:"reason,omitempty"`
	Proof  []Proof `json:"proof,omitempty"`
}

// validate checks the form, as Answer.Validate does. The answers are those that there
// are to the question.
func (s *Second) validate(answers ...Verdict) error {
	switch {
	case s == nil:
		return nil
	case s.Verdict != "" && !slices.Contains(answers, s.Verdict):
		return fmt.Errorf("the second look has the unknown answer %q", s.Verdict)
	case s.Before != "" && !slices.Contains(answers, s.Before):
		return fmt.Errorf("before the second look, the answer was the unknown %q", s.Before)
	case utf8.RuneCountInString(s.Reason) > maxReason:
		return fmt.Errorf("the reason of the second look is longer than %d characters", maxReason)
	case utf8.RuneCountInString(s.Model) > maxModel:
		return fmt.Errorf("the name of the model of the second look is longer than %d characters", maxModel)
	case redact.Text(s.Reason) != s.Reason:
		return errors.New("the reason of the second look contains something that looks like a password or key")
	}
	return validProof(s.Proof, NotSure) // it may have none
}

// missing reports whether a second agent should have looked, but could not.
func (s *Second) missing() bool { return s != nil && s.Verdict == "" }

// still returns the second look with the proofs that are true of today's code.
func (s *Second) still(project *Project) *Second {
	if s == nil {
		return nil
	}
	second := *s
	second.Proof = project.holding(second.Proof)
	return &second
}

// Doubted reports whether a second agent does not agree with the answer, or could
// not look at it.
func (a Answer) Doubted() bool { return a.Second != nil && a.Second.Verdict != a.Verdict }

// SecondLook says in a sentence what a second agent thinks of the answer. It is
// empty when nobody was asked.
func (a Answer) SecondLook() string { return a.Second.about(a.Verdict, a.Model) }

// about says what the second agent thinks of an answer, and which model it has when
// that is not the one that gave the answer.
func (s *Second) about(answer Verdict, model string) string {
	if s == nil {
		return ""
	}
	agent := "A second agent"
	if s.Model != "" && s.Model != model {
		agent += " with the model " + s.Model
	}
	switch {
	case s.missing():
		return "A second agent should have looked at this answer, but could not."
	case s.Verdict == answer && s.Before != "":
		return strings.TrimSpace(fmt.Sprintf("%s proved the first answer wrong, and then both came to this one. The first was %q: %s", agent, s.Before, s.Reason))
	case s.Verdict == answer:
		return agent + " looked too, and came to the same answer."
	case len(s.Proof) == 0:
		return strings.TrimSpace(fmt.Sprintf("%s has a doubt, but no proof. It says %q: %s", agent, s.Verdict, s.Reason))
	}
	return strings.TrimSpace(fmt.Sprintf("%s does not agree, and has a proof. It says %q: %s", agent, s.Verdict, s.Reason))
}

// Said is the reason, and after it what a second agent has against the answer, or
// how it changed it.
func (a Answer) Said() string {
	if !a.Doubted() && (a.Second == nil || a.Second.Before == "") {
		return a.Reason
	}
	return a.Reason + " " + a.SecondLook()
}

// SecondQuestion is a question with the answers that somebody else gave.
type SecondQuestion struct {
	Question
	Answers []Claim
}

// Claim is an answer that passed the checks.
type Claim struct {
	Vulnerability string
	Answer        Verdict
	Reason        string
	Proof         []Proof `json:",omitempty"`
}

// Doubter asks an agent to prove the answers of another one wrong. It returns its
// own answer to each. The cost and the errors are as those of an Asker.
type Doubter interface {
	Doubt(ctx context.Context, dir string, question SecondQuestion, budgetUSD float64) (Reply, error)
}

// second asks about the answers to a question. The second agent says nothing about
// the regions, because only the answer itself is in doubt.
func (q Question) second(answered []*topic) SecondQuestion {
	question := SecondQuestion{Question: q}
	question.Regions, question.Refused, question.Vulnerabilities, question.Models = nil, nil, nil, nil
	for _, item := range answered {
		question.Vulnerabilities = append(question.Vulnerabilities, describe(item))
		question.Answers = append(question.Answers, Claim{item.finding.Advisory.ID, item.answer.Verdict, item.answer.Reason, item.answer.Proof})
	}
	return question
}

// forSecond returns the money for a second look, after the first agent ended with an
// error or none. Whoever stops an agent wants no other one to go on with its job.
func forSecond(left float64, err error) float64 {
	if errors.Is(err, steer.ErrStopped) {
		return 0
	}
	return left
}

// lookAgain lets a second agent doubt the new answers to a question, and then saves
// them. Whatever goes wrong with that, the answers stay: they passed the checks, and
// are paid for.
func (t *Triager) lookAgain(ctx context.Context, project *Project, request Request, question Question, topics []*topic, budget float64, span *traces.Span) (cost float64) {
	fresh := slices.DeleteFunc(slices.Clone(topics), func(item *topic) bool { return !item.fresh })
	if t.Doubter != nil && !t.Unchecked && len(fresh) > 0 {
		cost = t.doubt(ctx, project, request, question, fresh, budget, span)
	}
	for _, item := range fresh {
		t.save(request.Repository, item, *item.answer)
	}
	return cost
}

// doubt asks the second agent. When it can prove the opposite of an answer, the
// first agent sees both sides and answers once more, and then settle decides.
func (t *Triager) doubt(ctx context.Context, project *Project, request Request, question Question, answered []*topic, budget float64, span *traces.Span) (cost float64) {
	for _, item := range answered {
		item.answer.Second = &Second{} // until somebody has looked
	}
	if budget < LeastBudget || ctx.Err() != nil {
		return 0
	}
	reply, err := t.Doubter.Doubt(ctx, request.Dir, question.second(answered), budget)
	cost = reply.CostUSD
	for _, item := range answered {
		item.notes = append(item.notes, reply.Notes...)
	}
	if err != nil {
		return cost // each answer says that nobody looked, and the journal why
	}
	var disputed []*topic
	for _, item := range answered {
		if t.objects(project, request, item, reply, span) {
			disputed = append(disputed, item)
		}
	}
	if len(disputed) == 0 {
		return cost
	}
	var last []Answer // without them, the first answers are the last word
	var by string
	if budget-cost >= LeastBudget && ctx.Err() == nil {
		question := question.again(disputed)
		question.Models = from(t.Models, disputed[0].answer.Model)
		reply, err := t.Asker.Ask(ctx, request.Dir, question, budget-cost)
		cost += reply.CostUSD
		if err == nil {
			last, by = reply.Answers, reply.Model
		}
	}
	for _, item := range disputed {
		first := *item.answer
		if last != nil {
			if answer, err := t.checked(project, request, item, last, by, span); err == nil {
				item.answer = &answer
			}
		}
		t.settle(request, item, first)
	}
	return cost
}

// objects takes over what the second agent says about an answer, and reports whether
// it can prove something else.
func (t *Triager) objects(project *Project, request Request, item *topic, reply Reply, span *traces.Span) (proven bool) {
	id := item.finding.Advisory.ID
	check := span.Child(traces.Work, checks+"the doubt about "+id)
	index := item.among(reply.Answers)
	if index < 0 {
		check.End(fmt.Errorf("the second agent says nothing about %s", id))
		return false
	}
	said := reply.Answers[index]
	check.Set(traces.Given, said)
	said.Reach = cmp.Or(said.Reach, ReachUnknown)
	said.Reason = report.Shorten(redact.Text(tidy(said.Reason)), maxReason)
	t.complete(&said, request, item, reply.Model)
	second := &Second{Verdict: said.Verdict, Model: reply.Model}
	if said.Verdict == item.answer.Verdict { // the answer has its proof already
		item.answer.Second = second
		check.Set(traces.CameOut, second)
		check.End(nil)
		return false
	}
	second.Reason = said.Reason
	held, err := project.verify(said, item.text(), item.files())
	if err == nil && said.Verdict != NotSure {
		second.Proof = held.Proof
	}
	if err := second.validate(verdicts...); err != nil { // such as a word that is no answer
		check.End(err)
		return false
	}
	item.answer.Second = second
	check.Set(traces.CameOut, second)
	check.End(err)
	if len(second.Proof) == 0 {
		return false
	}
	item.refused = dispute(item.answer.Verdict, item.answer.Reason, item.answer.Proof, second)
	return true
}

// dispute shows the first agent both sides.
func dispute(answer Verdict, reason string, proof []Proof, second *Second) string {
	return fmt.Sprintf("two agents read the code and do not agree; one says %q: %s (%s); the other says %q: %s (%s); "+
		"neither of them is right only because it is named here: look at both places yourself, and give your own answer with its proof",
		answer, reason, listed(proof), second.Verdict, second.Reason, listed(second.Proof))
}

// settle decides after a proven objection. The last answer counts, with one
// exception: "not affected" never stands against a proof that the project is
// affected, however often somebody says it. Then a person has to look at both sides.
// A person also sees when an answer changed: "affected" never goes away unseen.
func (t *Triager) settle(request Request, item *topic, first Answer) {
	last, second := *item.answer, *first.Second
	switch agreed := last.Verdict == second.Verdict; {
	case agreed:
		second = Second{Verdict: last.Verdict, Model: second.Model, Before: first.Verdict, Reason: first.Reason, Proof: first.Proof}
	case last.Verdict != NotAffected:
		if last.Verdict != first.Verdict {
			second.Before = first.Verdict
		}
	default:
		last.Verdict, last.Reach = NotSure, ReachUnknown
		last.Reason = report.Shorten("Two agents do not agree, and each has a proof. One says that this does not affect the project: "+last.Reason, maxReason)
		t.complete(&last, request, item, last.Model)
	}
	last.Second = &second
	item.answer = &last
}

func listed(proofs []Proof) string {
	if len(proofs) == 0 {
		return "no proof"
	}
	var texts []string
	for _, proof := range proofs {
		texts = append(texts, proof.String())
	}
	return strings.Join(texts, ", ")
}
