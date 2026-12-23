package tracker

import (
	"maps"
	"slices"
	"time"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/publish"
	"github.com/yezz123/mendwire/internal/triage"
)

// current is one finding of this run, and what follows from it.
type current struct {
	repository string
	finding    model.Finding
	answer     *answer // nil without one
	decision   triage.Decision
}

// merge updates the records with new results and returns the IDs in the order
// to handle them. Projects that could not be checked keep their state.
func (t *Tracker) merge(records map[string]*record, results bundle.Bundle, published []publish.Result, now time.Time) []string {
	var found []current
	for _, repository := range results.Repositories {
		if repository.Error != "" || !repository.Scan.Complete() {
			continue
		}
		resolve(records, repository, now)
		found = append(found, t.findings(records, repository)...)
	}
	slices.SortStableFunc(found, func(a, b current) int {
		return triage.Compare(a.finding, b.finding, a.decision.Priority, b.decision.Priority)
	})

	var order []string
	for _, item := range found {
		advisory, component := item.finding.Advisory, item.finding.Component
		if !slices.Contains(order, advisory.ID) {
			order = append(order, advisory.ID)
		}
		if records[advisory.ID] == nil {
			records[advisory.ID] = &record{ID: advisory.ID}
		}
		state := records[advisory.ID]
		state.update(advisory)
		state.keep(item.repository, component, item.answer)
		p := state.seen(item.repository, component, now)
		p.Fixed, p.OnlyInTools = item.finding.FixedVersion, triage.OnlyInTools(item.finding)
		p.Priority, p.Why = item.decision.Priority, item.decision.Why
		p.schedule(t.Config.Tracker.Deadlines.Days(p.Priority, triage.Attacked(item.finding)), now)
		p.link(published, item.finding)
	}
	for _, id := range slices.Sorted(maps.Keys(records)) {
		if !slices.Contains(order, id) {
			order = append(order, id)
		}
	}
	return order
}

// findings lists what needs an issue in a repository.
func (t *Tracker) findings(records map[string]*record, repository bundle.Repository) []current {
	shows := t.Config.Triage.Mode.Shows()
	var answers []triage.Answer
	if shows {
		answers = repository.Triage.Answers
	}
	var all []current
	for _, finding := range triage.Urgent(repository.Scan, answers, t.Config.Threshold(), t.Config.IgnoreUnfixed) {
		item := current{repository: repository.Name, finding: finding, decision: triage.Decide(finding, nil)}
		if shows {
			item.answer = latest(records[finding.Advisory.ID], repository, finding)
		}
		if item.answer != nil {
			item.decision = triage.Decide(finding, &item.answer.Answer)
		}
		all = append(all, item)
	}
	return all
}

// link takes over what this run has published. An update is for a package, and
// a workaround is for one vulnerability in it.
func (p *place) link(published []publish.Result, finding model.Finding) {
	for _, made := range published {
		if made.Repository != p.Repository || made.Ecosystem != finding.Component.Ecosystem || made.Package != finding.Component.Name {
			continue
		}
		switch {
		case made.Workaround == "" && made.URL != "":
			p.PullRequest, p.ChecksFail = made.URL, made.ChecksFail
		case made.Workaround == finding.Advisory.ID && made.URL != "":
			p.Workaround, p.Change = made.URL, ""
		case made.Workaround == finding.Advisory.ID && made.Change != "":
			p.Workaround, p.Change = "", made.Change
		}
	}
}

// resolve closes what a repository no longer has, or what a person accepted.
func resolve(records map[string]*record, repository bundle.Repository, now time.Time) {
	present, accepted := map[string]bool{}, map[string]string{}
	for _, finding := range repository.Scan.Findings {
		present[finding.Advisory.ID] = true
	}
	for _, ignored := range repository.Scan.Ignored {
		accepted[ignored.Advisory.ID] = ignored.Reason
	}
	for _, state := range records {
		if present[state.ID] {
			continue
		}
		for i := range state.Places {
			if p := &state.Places[i]; p.Repository == repository.Name && p.open() {
				p.ResolvedAt, p.Accepted = now, accepted[state.ID]
			}
		}
	}
}

// latest returns the newest answer about a finding: from this run, or else the
// one in the issue, as long as it is about the same version.
func latest(state *record, repository bundle.Repository, finding model.Finding) *answer {
	if found := triage.Find(repository.Triage.Answers, finding); found != nil {
		kept := *found
		kept.Basis, kept.Proof = "", slices.Clone(found.Proof)
		for i := range kept.Proof {
			kept.Proof[i].Text = "" // the link shows it to those who may see the code
		}
		return &answer{repository.Name, repository.Commit, kept}
	}
	if state == nil {
		return nil
	}
	for _, earlier := range state.Answers {
		if earlier.Repository == repository.Name && earlier.Matches(finding) && slices.Contains(earlier.Versions, finding.Component.Version) {
			return &earlier
		}
	}
	return nil
}
