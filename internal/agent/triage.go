package agent

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/yezz123/mendwire/internal/triage"
	"github.com/yezz123/mendwire/skills"
)

// Reader answers questions about a project. It cannot change anything.
type Reader struct{ Host }

// Ready explains why the reader cannot run, or returns nil.
func (r *Reader) Ready() error {
	names := r.Config.Triage.Models()
	if r.Config.Triage.SecondLook {
		names = r.Config.Triage.SecondModels() // they are among these
	}
	return r.readyAll(names)
}

// asked returns who answers a question, or without anybody the triage models.
func (r *Reader) asked(names []string) []string {
	if len(names) > 0 {
		return names
	}
	return r.Config.Triage.Models()
}

// Ask implements triage.Asker.
func (r *Reader) Ask(ctx context.Context, dir string, question triage.Question, budgetUSD float64) (triage.Reply, error) {
	return r.answer(ctx, dir, skills.Triage, r.asked(question.Models), question, question, budgetUSD)
}

// Doubt implements triage.Doubter. It is a job of its own, so the second agent knows
// nothing of how the first one came to its answers.
func (r *Reader) Doubt(ctx context.Context, dir string, question triage.SecondQuestion, budgetUSD float64) (triage.Reply, error) {
	return r.answer(ctx, dir, skills.SecondLook, r.Config.Triage.SecondModels(), question.Question, question, budgetUSD)
}

// answer has a question answered with the instructions of a skill. The data is what the
// model gets of it.
func (r *Reader) answer(ctx context.Context, dir, skill string, models []string, question triage.Question, data any, budgetUSD float64) (triage.Reply, error) {
	var reply triage.Reply
	result, err := r.do(ctx, job{
		models: models, dir: dir, repository: question.Repository, subject: question.Package, skill: skill, data: data,
		budgetUSD: budgetUSD, timeout: r.Config.Triage.Timeout,
		schema: schemaFor(question),
		accept: takeAnswers(&reply),
	})
	reply.CostUSD, reply.Model, reply.Notes = result.CostUSD, result.Model, result.Notes
	if err != nil {
		reply.Answers = nil
	}
	return reply, err
}

// AskAboutCode implements triage.CodeAsker.
func (r *Reader) AskAboutCode(ctx context.Context, dir string, question triage.CodeQuestion, budgetUSD float64) (triage.CodeReply, error) {
	return r.judge(ctx, dir, skills.Judge, r.asked(question.Models), question, question, budgetUSD)
}

// DoubtCode implements triage.CodeDoubter. Like Doubt, it is a job of its own.
func (r *Reader) DoubtCode(ctx context.Context, dir string, question triage.SecondCodeQuestion, budgetUSD float64) (triage.CodeReply, error) {
	return r.judge(ctx, dir, skills.DoubtCode, r.Config.Triage.SecondModels(), question.CodeQuestion, question, budgetUSD)
}

// judge is answer, for a question about places in the code. The question holds the code
// around them, so the agent may answer without opening a file.
func (r *Reader) judge(ctx context.Context, dir, skill string, models []string, question triage.CodeQuestion, data any, budgetUSD float64) (triage.CodeReply, error) {
	reply := triage.CodeReply{}
	result, err := r.do(ctx, job{
		models: models, dir: dir, repository: question.Repository, subject: question.File, skill: skill, data: data, shown: true,
		budgetUSD: budgetUSD, timeout: r.Config.Triage.Timeout, schema: codeForm,
		accept: func(answer json.RawMessage) error {
			var form struct {
				Answers []struct {
					Place int `json:"place"`
					triage.Judgement
				} `json:"answers"`
			}
			if err := json.Unmarshal(answer, &form); err != nil {
				return err
			}
			if form.Answers == nil {
				return errors.New("answers is missing")
			}
			reply.Judgements = map[int]triage.Judgement{}
			for _, one := range form.Answers {
				reply.Judgements[one.Place] = triage.Judgement{Verdict: one.Verdict, Reason: one.Reason, Proof: one.Proof}
			}
			return nil
		},
	})
	reply.CostUSD, reply.Model, reply.Notes = result.CostUSD, result.Model, result.Notes
	if err != nil {
		reply.Judgements = nil
	}
	return reply, err
}

// takeAnswers returns what reads the answers that a model hands in into reply.
func takeAnswers(reply *triage.Reply) func(json.RawMessage) error {
	return func(answer json.RawMessage) error {
		var form struct {
			Answers []triage.Answer `json:"answers"`
		}
		err := json.Unmarshal(answer, &form)
		reply.Answers = form.Answers
		if err == nil && form.Answers == nil {
			err = errors.New("answers is missing")
		}
		return err
	}
}

// schemaFor returns the form of the reply to a question. Mendwire checks the
// content itself. A model only hears about the exposure when there are regions,
// and may leave it out: that must not cost the answer.
func schemaFor(question triage.Question) string {
	if len(question.Regions) == 0 {
		return answerStart + answerEnd
	}
	return answerStart + exposureForm + answerEnd
}

const (
	answerStart = `{"type":"object","required":["answers"],"properties":{"answers":{"type":"array","items":{` +
		`"type":"object","required":["vulnerability","answer","reach","reason","proof"],"properties":{` +
		`"vulnerability":{"type":"string"},` +
		`"answer":{"type":"string","enum":["affected","not affected","not sure"]},` +
		`"reach":{"type":"string","enum":["easy","hard","unknown"]},` +
		`"reason":{"type":"string"},` +
		`"proof":{"type":"array","items":{"type":"object","properties":{` +
		`"file":{"type":"string"},"line":{"type":"integer"},"text":{"type":"string"},"search":{"type":"string"}}}}`
	exposureForm = `,"exposure":{"type":"array","items":{"type":"object","properties":{` +
		`"region":{"type":"string"},"exposure":{"type":"string"},"because":{"type":"string"}}}}`
	answerEnd = `}}}}}`

	// codeForm is the reply to a question about places in the code.
	codeForm = `{"type":"object","required":["answers"],"properties":{"answers":{"type":"array","items":{` +
		`"type":"object","required":["place","answer","reason","proof"],"properties":{` +
		`"place":{"type":"integer"},` +
		`"answer":{"type":"string","enum":["real","harmless","not sure"]},` +
		`"reason":{"type":"string"},` +
		`"proof":{"type":"array","items":{"type":"object","required":["file","line","text"],"properties":{` +
		`"file":{"type":"string"},"line":{"type":"integer"},"text":{"type":"string"}}}}}}}}}`
)
