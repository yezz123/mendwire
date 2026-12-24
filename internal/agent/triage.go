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
func (r *Reader) Ready() error { return r.ready(r.Config.Triage.Model) }

// Ask implements triage.Asker.
func (r *Reader) Ask(ctx context.Context, dir string, question triage.Question, budgetUSD float64) (triage.Reply, error) {
	var reply triage.Reply
	result, err := r.do(ctx, job{
		model: r.Config.Triage.Model, dir: dir, repository: question.Repository, subject: question.Package, skill: skills.Triage, data: question,
		budgetUSD: budgetUSD, timeout: r.Config.Triage.Timeout,
		schema: schemaFor(question),
		accept: takeAnswers(&reply),
	})
	reply.CostUSD = result.CostUSD
	if err != nil {
		reply.Answers = nil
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
)
