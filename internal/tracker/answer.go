package tracker

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/report"
	"github.com/yezz123/mendwire/internal/triage"
)

// acceptedFor is how long a suggested ignore entry lasts, in months.
const acceptedFor = 6

// describe explains one answer, with links to its proofs.
func describe(found answer) string {
	var out strings.Builder
	fmt.Fprintf(&out, "### %s: %s\n\n%s\n", report.Escape(found.Repository), found.Verdict, report.Escape(found.Reason))
	var proofs []string
	for _, proof := range found.Proof {
		if proof.Search != "" {
			proofs = append(proofs, "a search for "+report.Code(proof.Search)+" finds nothing")
			continue
		}
		proofs = append(proofs, report.Link(proof.String(), lineURL(found, proof)))
	}
	if len(proofs) > 0 {
		fmt.Fprintf(&out, "\nProof: %s.\n", strings.Join(proofs, ", "))
	}
	by := ""
	if found.Model != "" {
		by = " with the model " + report.Code(found.Model)
	}
	fmt.Fprintf(&out, "\nAn agent answered this on %s%s, and Mendwire looked up the proof.", found.Asked.Format(time.DateOnly), by)
	if found.Verdict != triage.NotAffected {
		out.WriteString("\n")
		return out.String()
	}
	fmt.Fprintf(&out, " No person has confirmed it, so the issue stays open. If you agree, add this to `mendwire.yml` in a pull request:\n\n```yaml\nignore:\n"+
		"  - id: %s\n    package: %s\n    repository: %s\n    reason: %s\n    until: %s\n```\n",
		quote(found.Vulnerability), quote(found.Package), quote(found.Repository), quote(found.Reason), found.Asked.AddDate(0, acceptedFor, 0).Format(time.DateOnly))
	return out.String()
}

// quote writes a text as a JSON string, which YAML understands too. It has no
// line breaks, so it cannot end the code block around it.
func quote(text string) string {
	data, err := json.Marshal(strings.ReplaceAll(text, "`", "'"))
	if err != nil { // plain strings always encode
		panic(err)
	}
	return string(data)
}

// lineURL links to the line in the version that the agent read.
func lineURL(found answer, proof triage.Proof) string {
	parts := strings.Split(proof.File, "/")
	for i, part := range parts {
		parts[i] = strings.NewReplacer("(", "%28", ")", "%29").Replace(url.PathEscape(part))
	}
	return fmt.Sprintf("https://github.com/%s/blob/%s/%s#L%d", found.Repository, found.Commit, strings.Join(parts, "/"), proof.Line)
}
