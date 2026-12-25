package publish

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/leak"
	"github.com/yezz123/mendwire/internal/marker"
	"github.com/yezz123/mendwire/internal/proposal"
	"github.com/yezz123/mendwire/internal/report"
)

func secretTitle(done []replaced) string {
	return "[mendwire] Read " + report.Count(len(done), "revoked secret") + " from the environment"
}

// secretMessage names no file and no variable, because GitHub finds commands in
// the message of a commit.
func secretMessage(count int) string {
	return "Read revoked secrets from the environment\n\n" +
		report.Count(count, "string") + " in the code became a variable of the environment.\n" +
		"The old values are still in the history of this repository.\n"
}

// secretPlaces lists what the code reads now. It never shows the code before.
func secretPlaces(repository, commit string, done []replaced) string {
	var out strings.Builder
	out.WriteString("| Where | Read this instead of the string |\n| --- | --- |\n")
	for _, change := range done[:min(len(done), maxListed)] {
		fmt.Fprintf(&out, "| %s | %s |\n", report.Link(fmt.Sprintf("%s:%d", change.File, change.Line), report.FileURL(repository, commit, change.File, change.Line)),
			report.Code(leak.Expression(change.File, change.Variable)))
	}
	writeMore(&out, len(done))
	if slices.ContainsFunc(done, func(r replaced) bool { return r.Others }) {
		out.WriteString("\nAt least one of the lines in `mendwire.yml` has more than one text. Make sure that this is about the secret, and not about another text of that line.\n")
	}
	return out.String()
}

// describeSecrets writes the text of the pull request. The names of files come
// from outside.
func describeSecrets(repository, commit string, done []replaced, record proposal.Batch) (string, error) {
	has := func(is func(string) bool) bool {
		return slices.ContainsFunc(done, func(r replaced) bool { return is(r.File) })
	}
	var out strings.Builder
	out.WriteString("**This does not end the leak.** The old values stay in the history of this repository, and in every copy of it. " +
		"In `mendwire.yml`, a person says that they are revoked. If one of them still works, revoke it before you do anything else here.\n\n" +
		"What this does: the code reads the new values from the environment, so that they never get into the code. " +
		"Mendwire made the change by fixed rules, and no model saw a secret. Gitleaks does not find these in the files any more.\n\n")
	out.WriteString(secretPlaces(repository, commit, done))
	out.WriteString("\n### Before you merge\n\n" +
		"- Give each variable its new value everywhere this code runs: on servers, in CI, and on the computers of developers. The variable stands for everything that was between the quotes.\n")
	if has(leak.Stops) {
		out.WriteString("- Python and Ruby stop with an error when a variable is missing.\n")
	}
	if has(func(file string) bool { return !leak.Stops(file) }) {
		out.WriteString("- JavaScript, TypeScript, Go and Java go on without an error when a variable is missing. If the code needs it, add a check.\n")
	}
	if has(leak.InBrowsers) {
		out.WriteString("- A browser has no such variables, and everybody can read what it gets. If this code runs in one, let your server use the secret instead.\n")
	}
	out.WriteString("- Mendwire has not run the code. Look at the checks below.\n" +
		"\nMendwire never merges a pull request. If you close this one, it does not propose the same change again.\n")
	text, err := marker.Append(report.Message(out.String()), record)
	if err == nil && len(text) > maxText {
		err = errors.New("there are too many secrets for one pull request")
	}
	return text, err
}
