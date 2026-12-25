package pipeline

import (
	"context"

	"github.com/yezz123/mendwire/internal/fix"
	"github.com/yezz123/mendwire/internal/triage"
)

// facts returns what people wrote about the project and about all of them, for an
// agent that changes code, and whether GitHub said that the repository is private.
// Its last message goes into the pull request, and in a public repository everybody
// can read that. So the agent only gets the texts, and a team only its facts, when
// the repository is private.
func (w *worker) facts(ctx context.Context) (notes, organization string, private bool) {
	notes, organization = w.repository.Facts, w.pipeline.Config.Organization.Facts
	if notes == "" && organization == "" && (w.pipeline.Agent == nil || !w.pipeline.Agent.Remembers()) {
		return "", "", false
	}
	if !w.isPrivate(ctx) {
		return "", "", false
	}
	return notes, organization, true
}

// learned returns the answers about the vulnerabilities of an update, for the agent
// that repairs it. They show where the project uses the package. The agent only gets
// them when its pull request could show them too, so never in a public repository.
func (w *worker) learned(ctx context.Context, plan fix.Plan) []triage.Answer {
	if !w.pipeline.Config.Triage.Mode.Shows() {
		return nil
	}
	var answers []triage.Answer
	seen := map[*triage.Answer]bool{}
	for _, finding := range plan.Findings {
		if answer := triage.Find(w.answers, finding); answer != nil && !seen[answer] {
			seen[answer] = true
			answers = append(answers, *answer)
		}
	}
	if len(answers) == 0 || !w.isPrivate(ctx) {
		return nil
	}
	return answers
}

// isPrivate asks GitHub once for each worker, and takes a repository for public
// when GitHub cannot say.
func (w *worker) isPrivate(ctx context.Context) bool {
	if w.privacy.asked {
		return w.privacy.private
	}
	w.privacy.asked = true
	if w.pipeline.GitHub == nil {
		return false
	}
	found, err := w.pipeline.GitHub.Repository(ctx, w.repository.Name)
	if err != nil {
		w.pipeline.Log.Warn("could not tell whether the repository is private, so the agent does not get the notes, the facts or the answers", "repository", w.repository.Name, "error", err)
		return false
	}
	w.privacy.private = found.Private
	return w.privacy.private
}
