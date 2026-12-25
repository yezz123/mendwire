package tracker

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/leak"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/report"
)

// revoked is what an issue about leaked secrets says about those that a person
// revoked.
type revoked struct {
	// canAsk says that Mendwire may open pull requests.
	canAsk bool
	// changes are the places that the code can read from the environment.
	changes []bundle.SecretChange
	// change says what to write. Only a public repository has it, because there a
	// pull request would show attackers where to look.
	change string
	left   []leak.Left
}

// maxLeft is how many reasons an issue lists.
const maxLeft = 20

func (r weaknessRecord) revokedText() string {
	var out strings.Builder
	if change := r.revoked.change; change != "" {
		fmt.Fprintf(&out, "\n### Read revoked secrets from the environment\n\nMendwire opened no pull request, because a public one would show attackers where to look. This does not end the leak: only revoking the secrets does.\n\n%s", change)
	}
	if left := r.revoked.left; len(left) > 0 {
		out.WriteString("\nMendwire cannot take these revoked secrets out of the code:\n\n")
		for _, item := range left[:min(len(left), maxLeft)] {
			fmt.Fprintf(&out, "- %s: %s\n", report.Link(fmt.Sprintf("%s:%d", item.File, item.Line), report.FileURL(r.Project.Repository, item.Commit, item.File, item.Line)), report.Escape(item.Reason))
		}
		if more := len(left) - maxLeft; more > 0 {
			fmt.Fprintf(&out, "- and %d more\n", more)
		}
	}
	index := slices.IndexFunc(r.Found, r.canAskAbout)
	if index < 0 {
		return out.String()
	}
	found := r.Found[index]
	fmt.Fprintf(&out, "\nHave you revoked one? Then Mendwire can prepare the code for the new one. Add this to `mendwire.yml` in a pull request, with a name of your choice for the variable:\n\n"+
		"```yaml\nrevoked:\n  - repository: %s\n    path: %s\n    line: %d\n    commit: %s\n    variable: %s\n```\n\n"+
		"A draft pull request then reads the new one from the environment. For a public repository, this issue shows the change instead.\n",
		quote(r.Project.Repository), quoteFile(found.File), found.Line, quote(r.Commit), variableFor(found.Rule))
	return out.String()
}

// asks reports whether the text has an entry to copy.
func (r weaknessRecord) asks() bool { return slices.ContainsFunc(r.Found, r.canAskAbout) }

// canAskAbout reports whether Mendwire could replace a secret, if a person says
// that it is revoked.
func (r weaknessRecord) canAskAbout(found model.Weakness) bool {
	named := slices.ContainsFunc(r.revoked.changes, func(c bundle.SecretChange) bool {
		return c.File == found.File && slices.ContainsFunc(c.Places, func(p leak.Place) bool { return p.Line == found.Line })
	}) || slices.ContainsFunc(r.revoked.left, func(l leak.Left) bool {
		return l.File == found.File && l.Line == found.Line && l.Reason != leak.Another
	})
	return r.revoked.canAsk && !named && r.Commit != "" && leak.Expression(found.File, "X") != "" && len(bundle.Protected([]string{found.File})) == 0
}

var notInName = regexp.MustCompile(`[^A-Z0-9]+`)

// variableFor suggests a name. A project can have rules of its own, with any name.
func variableFor(rule string) string {
	name := strings.Trim(notInName.ReplaceAllString(strings.ToUpper(rule), "_"), "_")
	if name == "" || name[0] <= '9' || len(name) > 60 {
		return "NEW_SECRET"
	}
	return name
}
