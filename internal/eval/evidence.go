package eval

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/agent"
	"github.com/yezz123/mendwire/internal/grade"
)

// Several parts of a team fall back without a word: a model without a
// provider works alone, a graph without graphify draws nothing, and a memory
// that fails is skipped. So an arm counts only when the trace shows that its
// part really worked.

// noTeam reports whether no lead of a team asked the model anything. Then the
// arm ran without a team, or its team never started.
func noTeam(runs []agent.TeamRun) bool {
	return !slices.ContainsFunc(runs, func(run agent.TeamRun) bool { return run.LeadTurns > 0 })
}

// graphSilent reports whether no graph tool drew a map.
func graphSilent(runs []agent.TeamRun) bool {
	return !slices.ContainsFunc(runs, func(run agent.TeamRun) bool { return run.GraphMaps > 0 })
}

// reminded reports whether every lead that started in a graded half saw a fact
// that was kept before it, in the warm-up or earlier in the same half. The runs
// come in the order they ended, and a team saves its facts before it ends.
// Memory errors do not count. A save that fails does the answer before it no
// harm, and a later lead cannot see what was never saved.
func reminded(warmUp, graded []agent.TeamRun) bool {
	var kept []string
	for _, run := range warmUp {
		kept = append(kept, run.Kept...)
	}
	for _, run := range graded {
		if run.LeadTurns > 0 && !slices.ContainsFunc(kept, func(fact string) bool { return shows(run, fact) }) {
			return false
		}
		kept = append(kept, run.Kept...)
	}
	return true
}

// remindedApart is reminded for a made group, which has a memory of its own.
// Only facts of the warm-up count, and not what the group itself kept.
func remindedApart(warmUp, graded []agent.TeamRun) bool {
	return !slices.ContainsFunc(graded, func(run agent.TeamRun) bool { return !reminded(warmUp, []agent.TeamRun{run}) })
}

// recalled reports whether a lead started, and every lead that did saw each
// planted note.
func recalled(runs []agent.TeamRun, plant []string) bool {
	started := false
	for _, run := range runs {
		if run.LeadTurns == 0 {
			continue
		}
		started = true
		if slices.ContainsFunc(plant, func(note string) bool { return !shows(run, note) }) {
			return false
		}
	}
	return started
}

// shows reports whether the lead's first request held a fact of the memory. The
// program shows each fact as a JSON text, so this looks for that text, with its
// quotation marks. A short fact is then not mistaken for a word of the task.
func shows(run agent.TeamRun, fact string) bool {
	var text strings.Builder
	encoder := json.NewEncoder(&text)
	encoder.SetEscapeHTML(false) // JSON.stringify leaves <, > and & as they are
	_ = encoder.Encode(fact)     // a text can always be encoded
	return strings.Contains(run.FirstPrompt, strings.TrimSpace(text.String()))
}

// neverAsked lists the reasons of questions that never got to the agent.
var neverAsked = []grade.Reason{
	grade.ReasonStopped, grade.ReasonPackageMissing, grade.ReasonDevelopmentOnly, grade.ReasonPatchFailed, grade.ReasonInventoryFailed, grade.ReasonCrashed,
}

// voided is a question that does not count, because its arm did not run. One
// that never got to the agent does not count anyway, and keeps its own reason.
func voided(q grade.QuestionResult, reason grade.Reason) grade.QuestionResult {
	if slices.Contains(neverAsked, q.Reason) {
		return q
	}
	q.Bucket, q.Reason, q.ProofMatch, q.Guessed = grade.CouldNotRun, reason, false, false
	return q
}

// void says that a slot did not run, and why. None of its questions counts.
func void(slot *grade.Slot, reason grade.Reason) {
	for i, q := range slot.Questions {
		slot.Questions[i] = voided(q, reason)
	}
	notRun(slot, reason)
	settle(slot)
}

// notRun gives a slot its status, and the reason for it. A crash comes before any
// other reason: it can have taken answers with it, and when only held-out
// questions crashed, nothing else in the file shows it.
func notRun(slot *grade.Slot, reason grade.Reason) {
	slot.Status, slot.Reason = grade.NotRun, reason
	if slices.ContainsFunc(slot.Questions, func(q grade.QuestionResult) bool { return q.Reason == grade.ReasonCrashed }) {
		slot.Reason = grade.ReasonCrashed
	}
}

// remembers checks a part whose agents had a memory. When a lead did not see what
// that held, the questions of the part did not run, for the given reason, and
// those of other parts still count.
func (p *part) remembers(seen bool, reason grade.Reason) {
	switch {
	case !p.reached: // nobody asked, so nobody could see anything
	case seen:
		p.seen = true
	default:
		p.missed = true
		for id, q := range p.results {
			p.results[id] = voided(q, reason)
		}
	}
}
