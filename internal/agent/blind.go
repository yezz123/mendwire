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
	models, err := r.models()
	if err != nil {
		return err
	}
	return r.readyAll(models)
}

// models returns who answers. Each needs a provider, because Claude Code always has
// tools of its own.
func (r *BlindReader) models() ([]string, error) {
	names := r.Config.Triage.Models()
	for _, name := range names {
		model, err := r.Config.FindModel(name)
		if err == nil && model.Provider.Name == config.Anthropic {
			err = errors.New("it runs in Claude Code, which cannot be kept from the files; use a model with its provider")
		}
		if err != nil {
			return nil, fmt.Errorf("the blind reader cannot use the model %q: %w", name, err)
		}
	}
	return names, nil
}

// Ask implements triage.Asker.
func (r *BlindReader) Ask(ctx context.Context, dir string, question triage.Question, budgetUSD float64) (triage.Reply, error) {
	var reply triage.Reply
	models, err := r.models()
	if err != nil {
		return reply, err
	}
	result, err := r.inTurn(ctx, job{
		models: models, dir: dir, repository: question.Repository, subject: question.Package, skill: skills.Triage, data: question,
		budgetUSD: budgetUSD, timeout: r.Config.Triage.Timeout,
		blind:  true,
		schema: schemaFor(question),
		accept: takeAnswers(&reply),
	}, func(config.Model) (string, way) { return "agent", r.runLoop })
	reply.CostUSD, reply.Model, reply.Notes = result.CostUSD, result.Model, result.Notes
	if err != nil {
		reply.Answers = nil
	}
	return reply, err
}
