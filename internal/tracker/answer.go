package tracker

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/report"
	"github.com/yezz123/mendwire/internal/triage"
)

// acceptedFor is how long a suggested ignore entry lasts, in months.
const acceptedFor = 6

// describe explains one answer, with links to its proofs. In a long issue, only
// the verdict is left. A person can have overruled it.
func describe(found answer, overruled bool) string {
	if found.Reason == "" {
		return fmt.Sprintf("%s: %s.\n", report.Escape(found.Repository), found.Verdict)
	}
	var out strings.Builder
	fmt.Fprintf(&out, "### %s: %s\n\n%s\n", report.Escape(found.Repository), found.Verdict, report.Escape(found.Reason))
	if len(found.Proof) > 0 {
		fmt.Fprintf(&out, "\nProof: %s.\n", links(found, found.Proof))
	}
	if second := found.SecondLook(); second != "" {
		fmt.Fprintf(&out, "\n%s\n", report.Escape(second))
		if len(found.Second.Proof) > 0 {
			fmt.Fprintf(&out, "\nIts proof: %s.\n", links(found, found.Second.Proof))
		}
	}
	if len(found.Exposure) > 0 {
		out.WriteString("\nCan an attacker reach it?\n\n")
		for _, exposure := range found.Exposure {
			fmt.Fprintf(&out, "- %s\n", report.Escape(exposure.String()))
		}
	}
	by := ""
	if found.Model != "" {
		by = " with the model " + report.Code(found.Model)
	}
	fmt.Fprintf(&out, "\nAn agent answered this on %s%s, and Mendwire looked up the proof.", found.Asked.Format(time.DateOnly), by)
	if overruled {
		out.WriteString(" A person says that it does affect the project, so this answer does not lower the priority.")
	}
	if found.Verdict != triage.NotAffected || overruled {
		out.WriteString("\n")
		return out.String()
	}
	fmt.Fprintf(&out, " No person has confirmed it, so the issue stays open. If you agree, add this to `mendwire.yml` in a pull request:\n\n```yaml\nignore:\n"+
		"  - id: %s\n    package: %s\n    repository: %s\n    reason: %s\n    until: %s\n```\n",
		quote(found.Vulnerability), quote(found.Package), quote(found.Repository), quote(found.Reason), found.Asked.AddDate(0, acceptedFor, 0).Format(time.DateOnly))
	return out.String()
}

// links names the proofs, with a link to each line.
func links(found answer, proofs []triage.Proof) string {
	var texts []string
	for _, proof := range proofs {
		if proof.Search != "" {
			texts = append(texts, "a search for "+report.Code(proof.Search)+" finds nothing")
			continue
		}
		texts = append(texts, report.Link(proof.String(), report.FileURL(found.Repository, found.Commit, proof.File, proof.Line)))
	}
	return strings.Join(texts, ", ")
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

// quoteFile is like quote, but keeps every character, because a name has to stay
// exactly the same.
func quoteFile(name string) string {
	data, err := json.Marshal(name)
	if err != nil { // plain strings always encode
		panic(err)
	}
	return strings.ReplaceAll(string(data), "`", `\u0060`)
}
