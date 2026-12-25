package publish

import (
	"errors"
	"fmt"
	"strings"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/marker"
	"github.com/yezz123/mendwire/internal/proposal"
	"github.com/yezz123/mendwire/internal/report"
	"github.com/yezz123/mendwire/internal/scanner"
	"github.com/yezz123/mendwire/internal/triage"
)

// codeTitle leaves out the name of a file that could hold a command for GitHub.
func codeTitle(repair bundle.CodeRepair) string {
	text := "[mendwire] Repair " + repair.Rule
	if word.MatchString(repair.File) && !report.NamesIssue(repair.File) {
		text += " in " + repair.File
	}
	return report.Shorten(text, github.MaxTitle)
}

// codeMessage names no file, as repairMessage.
func codeMessage(repair bundle.CodeRepair) string {
	title, _, _ := scanner.CodeRule(repair.Rule)
	return fmt.Sprintf("Repair a mistake in the code\n\nThe rule %s found it:\n%s\n", repair.Rule, title)
}

// describeCode writes the text of the pull request. The names of files, the output
// of the tests and everything from the agent come from outside.
func describeCode(repository, commit string, repair bundle.CodeRepair, judgements []triage.Judgement, record proposal.Batch) (string, error) {
	title, _, _ := scanner.CodeRule(repair.Rule)
	link := func(file string, line int) string {
		return report.Link(fmt.Sprintf("%s:%d", file, line), report.FileURL(repository, commit, file, line))
	}
	var out strings.Builder
	fmt.Fprintf(&out, "**An agent wrote this change, so read every line before you merge it.** It repairs %s where the rule %s found a mistake, and where an agent said that the mistake is real.\n\n> %s\n",
		report.Count(len(repair.Lines), "place"), report.Code(repair.Rule), report.Escape(title))

	out.WriteString("\n### Why it is a mistake\n\n")
	for i, judgement := range judgements {
		if i == maxListed {
			fmt.Fprintf(&out, "- and %d more\n", len(judgements)-i)
			break
		}
		fmt.Fprintf(&out, "- %s: %s", link(judgement.File, judgement.Line), report.Escape(judgement.Reason))
		var proofs []string
		for _, proof := range judgement.Proof {
			if proof.File != "" {
				proofs = append(proofs, link(proof.File, proof.Line))
			}
		}
		if len(proofs) > 0 {
			out.WriteString(" See " + report.Some(proofs, maxListed) + ".")
		}
		out.WriteString("\n")
	}

	if agent := repair.Agent; agent != nil && agent.Summary != "" {
		fmt.Fprintf(&out, "\n### What the agent changed\n\nThis is what %s says about its work:\n\n> %s\n", author(agent), report.Escape(agent.Summary))
	}

	tests := make([]string, len(repair.Tests))
	for i, file := range repair.Tests {
		tests[i] = report.Code(file)
	}
	fmt.Fprintf(&out, "\n### What Mendwire checked\n\n"+
		"- The new test in %s fails without the change and passes with it.\n"+
		"- All other tests of the project still pass.\n"+
		"- Opengrep no longer finds the mistake, and finds no new one.\n", report.Some(tests, maxListed))
	writeFolded(&out, "What the tests say without the change", repair.Output)

	out.WriteString("\n### Before you merge\n\nNobody has checked this yet:\n\n" +
		"- Does the test fail because of the mistake, and not for another reason?\n" +
		"- Can a stranger still get to the same weak spot in another way?\n" +
		"- Does the code still do everything that people use it for?\n" +
		"\nMendwire never merges a pull request. It keeps this one up to date until someone else pushes to the branch. If you close it, Mendwire does not propose the same repair again. To accept the rule for this file, add it to `ignore` in `mendwire.yml` as `" + scanner.Opengrep + "/" + repair.Rule + "`.\n")
	text, err := marker.Append(report.Message(out.String()), record)
	if err == nil && len(text) > maxText {
		err = errors.New("the text about this repair is too long for a pull request")
	}
	return text, err
}
