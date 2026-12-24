package pipeline

import "context"

// facts returns what people wrote about the project and about all of them, for an
// agent that changes code. Its last message goes into the pull request, and in a
// public repository everybody can read that. So the agent only gets the texts when
// GitHub says that the repository is private.
func (w *worker) facts(ctx context.Context) (notes, organization string) {
	notes, organization = w.repository.Facts, w.pipeline.Config.Organization.Facts
	if notes == "" && organization == "" || w.pipeline.GitHub == nil {
		return "", ""
	}
	found, err := w.pipeline.GitHub.Repository(ctx, w.repository.Name)
	if err != nil {
		w.pipeline.Log.Warn("could not tell whether the repository is private, so the agent does not get the notes", "repository", w.repository.Name, "error", err)
	}
	if err == nil && found.Private {
		return notes, organization
	}
	return "", ""
}
