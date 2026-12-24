package agent

import (
	"context"
	"errors"
	"fmt"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/triage"
	"github.com/yezz123/mendwire/skills"
)

// BlindReader answers questions about a project without reading its files. It
// has no tool but the one that hands in the answer. The eval uses it as the arm
// that has no code.
type BlindReader struct{ Host }

// Ready explains why no question could be answered blind, or returns nil.
func (r *BlindReader) Ready() error {
	if _, err := r.model(); err != nil {
		return err
	}
	return r.ready(r.Config.Triage.Model)
}

// model returns the model that answers. It needs a provider, because Claude Code
// always has tools of its own.
func (r *BlindReader) model() (config.Model, error) {
	model, err := r.Config.FindModel(r.Config.Triage.Model)
	if err == nil && model.Provider.Name == config.Anthropic {
		err = errors.New("it runs in Claude Code, which cannot be kept from the files; use a model with its provider")
	}
	if err != nil {
		return config.Model{}, fmt.Errorf("the blind reader cannot use the model %q: %w", r.Config.Triage.Model, err)
	}
	return model, nil
}

// Ask implements triage.Asker.
func (r *BlindReader) Ask(ctx context.Context, dir string, question triage.Question, budgetUSD float64) (triage.Reply, error) {
	var reply triage.Reply
	model, err := r.model()
	if err != nil {
		return reply, err
	}
	result, err := r.record(ctx, "agent", model, job{
		model: r.Config.Triage.Model, dir: dir, repository: question.Repository, subject: question.Package, skill: skills.Triage, data: question,
		budgetUSD: budgetUSD, timeout: r.Config.Triage.Timeout,
		blind:  true,
		schema: schemaFor(question),
		accept: takeAnswers(&reply),
	}, r.runLoop)
	reply.CostUSD = result.CostUSD
	if err != nil {
		reply.Answers = nil
	}
	return reply, err
}
