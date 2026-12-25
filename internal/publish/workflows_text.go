package publish

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/marker"
	"github.com/yezz123/mendwire/internal/proposal"
	"github.com/yezz123/mendwire/internal/report"
	"github.com/yezz123/mendwire/internal/workflow"
)

func repairTitle(done []repaired) string {
	return "[mendwire] Repair " + report.Count(len(done), "unsafe setting") + " in GitHub Actions workflows"
}

// repairMessage names no file and no action, because GitHub finds commands in the
// message of a commit.
func repairMessage(done []repaired) string {
	var out strings.Builder
	out.WriteString("Repair unsafe settings in GitHub Actions workflows\n\nFixes what zizmor found:\n")
	for _, rule := range workflow.Rules {
		count := 0
		for _, repair := range done {
			if repair.Rule == rule {
				count++
			}
		}
		if count > 0 {
			fmt.Fprintf(&out, "- %s: %d\n", rule, count)
		}
	}
	return out.String()
}

// describeRepairs writes the text of the pull request. The names of files,
// actions and tags come from outside.
func describeRepairs(repository, commit string, done []repaired, record proposal.Batch) (string, error) {
	of := func(rule string) []repaired {
		return slices.DeleteFunc(slices.Clone(done), func(r repaired) bool { return r.Rule != rule })
	}
	link := func(repair repaired) string {
		return report.Link(fmt.Sprintf("%s:%d", repair.File, repair.Line), report.FileURL(repository, commit, repair.File, repair.Line))
	}
	var out strings.Builder
	fmt.Fprintf(&out, "[zizmor](https://docs.zizmor.sh) found %s that Mendwire can repair by fixed rules. No model wrote any of this, and zizmor does not find these problems any more.\n", report.Count(len(done), "unsafe setting"))

	if pins := of(workflow.Unpinned); len(pins) > 0 {
		out.WriteString("\n### Actions with a fixed commit\n\nWhoever controls an action can move a tag such as `v4` to other code. A commit always stays the same. Each commit here is the one that the tag has now, so the workflows run the same code as before.\n\n| Action | Tag | Commit | Where |\n| --- | --- | --- | --- |\n")
		for _, pin := range pins[:min(len(pins), maxListed)] {
			at := fmt.Sprintf("https://github.com/%s/commit/%s", source(pin.Action), pin.Pin.Commit)
			fmt.Fprintf(&out, "| %s | %s | %s, %s | %s |\n", report.Code(pin.Action), report.Code(pin.Ref), report.Link(pin.Pin.Commit[:12], at), report.Code(pin.Pin.Version), link(pin))
		}
		writeMore(&out, len(pins))
	}
	if keys := of(workflow.Credentials); len(keys) > 0 {
		out.WriteString("\n### Checkouts that do not keep their key\n\n`actions/checkout` leaves the key of the job in the folder of the project, where every later step can read it. `persist-credentials: false` stops that.\n\n")
		writePlaces(&out, keys, link)
	}
	if permissions := of(workflow.Permissions); len(permissions) > 0 {
		out.WriteString("\n### Fewer permissions\n\nThe token of these workflows or jobs can now only read the code of this repository. Before, it had every permission, or whatever the settings of the repository give.\n\n")
		writePlaces(&out, permissions, link)
	}

	out.WriteString("\n### Before you merge\n\n" +
		"- Look at the checks below. GitHub runs the changed workflows only for the events that start them, so one for releases or a schedule was not tried.\n")
	if len(of(workflow.Credentials))+len(of(workflow.Permissions)) > 0 {
		out.WriteString("- Mendwire looked for steps that push, publish or use the token, and left those workflows alone. It cannot look into your own scripts. If one of them needs the key or a permission, add it to that job.\n")
	}
	if len(of(workflow.Unpinned)) > 0 {
		out.WriteString("- A fixed commit gets no updates by itself. Dependabot and Renovate can update it, and the version behind it.\n")
	}
	out.WriteString("\nMendwire never merges a pull request. If you close this one, it does not propose the same repairs again. To accept a rule for good, add it to `ignore` in `mendwire.yml`, for example as `zizmor/" + done[0].Rule + "`.\n")

	text, err := marker.Append(report.Message(out.String()), record)
	if err == nil && len(text) > maxText {
		err = errors.New("there are too many repairs for one pull request")
	}
	return text, err
}

// source returns the repository of an action, which can be in a folder there.
func source(action string) string {
	parts := strings.SplitN(action, "/", 3)
	return strings.Join(parts[:min(len(parts), 2)], "/")
}

func writePlaces(out *strings.Builder, places []repaired, link func(repaired) string) {
	for _, place := range places[:min(len(places), maxListed)] {
		fmt.Fprintf(out, "- %s\n", link(place))
	}
	writeMore(out, len(places))
}

func writeMore(out *strings.Builder, count int) {
	if count > maxListed {
		fmt.Fprintf(out, "\nand %d more.\n", count-maxListed)
	}
}
