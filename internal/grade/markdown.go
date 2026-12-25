package grade

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/report"
)

// Markdown writes the report for a comment that the labellers read. It names
// no question: no ID, no group, no advisory and no package. It has only arms,
// counts, rates, bounds, costs and times. The slots that did not finish come
// first, then the table of all repositories, the arms set against each other
// and how the region labels compare with the code answers, and last a table
// for each repository. A comment that is too long loses the end, so the most
// important part comes first.
func Markdown(r Results) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## Mendwire eval: %s run\n\n", cell(r.Kind))
	fmt.Fprintf(&b, "Mendwire %s, started %s.\n\n", cell(r.Mendwire), r.Started.UTC().Format("2006-01-02 15:04 UTC"))
	b.WriteString("Same, its interval, the pools, the bound and the comparisons count each question once, with its repeats combined. " +
		"Same is out of every question, so a short run cannot look better. Random and Enriched split it by pool. " +
		"The bound counts only the eligible questions that got an answer. " +
		"Unstable counts the questions whose repeats differ. " +
		"Exposure counts each labelled region of a question once, made questions too. " +
		"The other columns add up every repeat. Made questions are scored apart.\n\n")

	if r.Mix != "" {
		var parts []string
		for part := range strings.SplitSeq(r.Mix, ", ") { // each is short enough, and together they may not be
			parts = append(parts, cell(part))
		}
		fmt.Fprintf(&b, "The mix: %s.\n\n", strings.Join(parts[:min(len(parts), maxMix)], ", "))
	}
	writeUnfinished(&b, r)
	var all []entry
	for _, repo := range r.Repositories {
		all = append(all, repo.entries()...)
	}
	b.WriteString("### All repositories\n\n")
	writeTable(&b, r.Arms, totalsOf(all))

	writeComparisons(&b, r.Arms)
	writePlans(&b, r.Plans)

	var regions RegionSummary
	for _, repo := range r.Repositories {
		regions.Labelled += repo.Regions.Labelled
		regions.Differs += repo.Regions.Differs
	}
	fmt.Fprintf(&b, "### Regions\n\nRegion labels differ from the code answer in %d of %d.\n\n", regions.Differs, regions.Labelled)

	for _, repo := range r.Repositories {
		fmt.Fprintf(&b, "### %s\n\n", cell(repo.Name))
		writeTable(&b, repo.Arms, totalsOf(repo.entries()))
	}
	return b.String()
}

// maxName is the most characters that the report shows of a name.
const maxName = 120

// cell makes a name from the results file safe for a line or a table cell. The
// file comes from a job that read other people's code, so a name must not be
// able to mention anybody, link, add HTML or start a new line or cell. It is
// also cut short.
func cell(s string) string {
	return report.EscapeLinks(report.Shorten(report.Plain(s), maxName))
}

const (
	// maxMix is how many models of a mix the report names.
	maxMix = 10
	// maxUnfinished is how many bytes the slots that did not finish may take. The
	// table of all repositories comes after them, and has to fit in the comment.
	maxUnfinished = 10_000
	// maxNamed is how many repositories one line names.
	maxNamed = 3
)

// writeUnfinished counts the slots that did not run to the end, with one line for
// each status, reason, model and arm.
func writeUnfinished(b *strings.Builder, r Results) {
	type kind struct {
		status Status
		reason Reason
		armKey
	}
	type tally struct {
		slots        int
		repositories []string
	}
	found := map[kind]*tally{}
	var order []kind
	for _, repo := range r.Repositories {
		for _, s := range repo.Slots {
			if s.Status == Done {
				continue
			}
			k := kind{s.Status, s.Reason, armKey{s.Model, s.Arm}}
			if found[k] == nil {
				found[k] = &tally{}
				order = append(order, k)
			}
			found[k].slots++
			if name := cell(repo.Name); !slices.Contains(found[k].repositories, name) {
				found[k].repositories = append(found[k].repositories, name)
			}
		}
	}
	if len(order) == 0 {
		return
	}
	b.WriteString("### Not finished\n\n")
	size, more := 0, 0
	for _, k := range order {
		t := found[k]
		why := ""
		if k.reason != "" {
			why = " (" + cell(string(k.reason)) + ")"
		}
		line := fmt.Sprintf("- %s%s: %s, %s: %s in %s (%s)\n", k.status, why, cell(k.model), cell(k.arm),
			report.Count(t.slots, "slot"), report.Count(len(t.repositories), "repository"), report.Some(t.repositories, maxNamed))
		if size += len(line); size > maxUnfinished {
			more += t.slots
			continue
		}
		b.WriteString(line)
	}
	if more > 0 {
		fmt.Fprintf(b, "- and %s\n", report.Count(more, "more slot"))
	}
	b.WriteString("\n")
}

// total adds up the slots of one model and one arm.
type total struct {
	counts                Counts
	proofMatches, guessed int
	costUSD, seconds      float64
}

func totalsOf(entries []entry) map[armKey]total {
	out := map[armKey]total{}
	for _, e := range entries {
		s := e.slot
		k := armKey{s.Model, s.Arm}
		t := out[k]
		t.counts.Same += s.Counts.Same
		t.counts.Unsure += s.Counts.Unsure
		t.counts.Unfinished += s.Counts.Unfinished
		t.counts.Different += s.Counts.Different
		t.counts.Dangerous += s.Counts.Dangerous
		t.counts.NotAsked += s.Counts.NotAsked
		t.counts.CouldNotRun += s.Counts.CouldNotRun
		t.proofMatches += s.ProofMatches
		t.guessed += s.Guessed
		if !e.again { // the same call is paid once
			t.costUSD += s.CostUSD
			t.seconds += s.Seconds
		}
		out[k] = t
	}
	return out
}

func percent(f float64) string { return fmt.Sprintf("%.1f%%", f*100) }

// writeTable writes one row for each arm.
func writeTable(b *strings.Builder, arms []ArmSummary, totals map[armKey]total) {
	if len(arms) == 0 {
		b.WriteString("Nothing ran.\n\n")
		return
	}
	b.WriteString("| Model | Arm | Same [low–high] | Random | Enriched | Made same | Unstable | Unsure | Unfinished | Different | Dangerous | Bound | Exposure | Proof matches | Guessed | Cost | Time |\n")
	b.WriteString("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|\n")
	for _, a := range arms {
		t := totals[armKey{a.Model, a.Arm}]
		same := fmt.Sprintf("%d/%d", a.Same, a.Total)
		if a.Total > 0 {
			same += fmt.Sprintf(" [%.0f–%.0f%%]", a.Low*100, a.High*100)
		}
		bound := "–"
		if a.Eligible > 0 {
			bound = fmt.Sprintf("%s (%d of %d)", percent(a.Bound), a.Dangerous, a.Eligible)
		}
		exposure := "–"
		if a.Exposure.Total > 0 {
			exposure = fmt.Sprintf("%d/%d, %d dangerous", a.Exposure.Same, a.Exposure.Total, a.Exposure.Dangerous)
		}
		fmt.Fprintf(b, "| %s | %s | %s | %d/%d | %d/%d | %d/%d | %d | %d | %d | %d | %d | %s | %s | %d | %d | $%.2f | %s |\n",
			cell(a.Model), cell(a.Arm), same, a.RandomSame, a.RandomTotal, a.EnrichedSame, a.EnrichedTotal, a.MadeSame, a.MadeTotal, a.Unstable,
			t.counts.Unsure, t.counts.Unfinished, t.counts.Different, t.counts.Dangerous, bound, exposure,
			t.proofMatches, t.guessed, t.costUSD, (time.Duration(t.seconds) * time.Second).String())
	}
	b.WriteString("\n")
}

// writeComparisons writes each pair of arms once. It counts questions, and says
// that the test counts groups.
func writeComparisons(b *strings.Builder, arms []ArmSummary) {
	position := map[armKey]int{}
	for i, a := range arms {
		position[armKey{a.Model, a.Arm}] = i
	}
	var lines []string
	for i, a := range arms {
		for _, v := range a.Versus {
			if j, ok := position[armKey{cmp.Or(v.Model, a.Model), v.Other}]; !ok || j < i {
				continue
			}
			this, other := cell(a.Arm), cell(v.Other)
			start := cell(a.Model) + ", " + this
			if v.Model != "" {
				this, other = cell(a.Model), cell(v.Model)
				start = cell(a.Arm) + ", " + this
			}
			verdict := "no clear difference"
			if v.Clear {
				verdict = "a clear difference"
			}
			lines = append(lines, fmt.Sprintf("- %s against %s: only %s right on %d, only %s right on %d, %s (p = %.3f over groups)",
				start, other, this, v.OnlyThis, other, v.OnlyOther, verdict, v.P))
		}
	}
	if len(lines) == 0 {
		return
	}
	b.WriteString("### Arms against each other\n\n")
	b.WriteString(strings.Join(lines, "\n"))
	b.WriteString("\n\n")
}
