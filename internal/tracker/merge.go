package tracker

import (
	"cmp"
	"maps"
	"slices"
	"time"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/publish"
	"github.com/yezz123/mendwire/internal/triage"
)

// merge updates the records with new results and returns the IDs in the order
// to handle them. Projects that could not be checked keep their state.
func (t *Tracker) merge(records map[string]*record, results bundle.Bundle, published []publish.Result, now time.Time) []string {
	var order []string
	pullRequests := map[string]publish.Result{}
	workarounds := map[string]publish.Result{}
	for _, result := range published {
		key := result.Repository + "\x00" + result.Ecosystem + "\x00" + result.Package
		switch {
		case result.Workaround != "":
			workarounds[key+"\x00"+result.Workaround] = result
		case result.URL != "":
			pullRequests[key] = result
		}
	}

	type entry struct {
		finding    model.Finding
		repository *bundle.Repository
		answer     *answer
		decision   triage.Decision
	}
	var current []entry
	for i := range results.Repositories {
		repository := &results.Repositories[i]
		if repository.Error != "" || !repository.Scan.Complete() {
			continue
		}
		t.resolve(records, repository, now)
		var answers []triage.Answer
		if t.Config.Triage.Mode.Shows() {
			answers = repository.Triage.Answers
		}
		for _, finding := range triage.Urgent(repository.Scan, answers, t.Config.Threshold(), t.Config.IgnoreUnfixed) {
			item := entry{finding: finding, repository: repository}
			if t.Config.Triage.Mode.Shows() {
				item.answer = latest(records[finding.Advisory.ID], repository, finding)
			}
			if item.answer == nil {
				item.decision = triage.Decide(finding, nil)
			} else {
				item.decision = triage.Decide(finding, &item.answer.Answer)
			}
			current = append(current, item)
		}
	}
	slices.SortStableFunc(current, func(a, b entry) int {
		return triage.Compare(a.finding, b.finding, a.decision.Priority, b.decision.Priority)
	})

	for _, item := range current {
		advisory, component := item.finding.Advisory, item.finding.Component
		state := records[advisory.ID]
		if state == nil {
			state = &record{ID: advisory.ID}
			records[advisory.ID] = state
		}
		if !slices.Contains(order, advisory.ID) {
			order = append(order, advisory.ID)
		}
		state.Severity, state.Summary, state.URL = advisory.Severity, advisory.Summary, advisory.URL
		state.Briefing, state.Published = advisory.Briefing, advisory.Published
		state.Exploited = ""
		if advisory.Exploited != nil {
			state.Exploited = cmp.Or(advisory.Exploited.Added, "an unknown day")
		}
		index := slices.IndexFunc(state.Places, func(p place) bool {
			return p.Repository == item.repository.Name && p.Path == component.Path && nameOf(p.Component) == component.Name
		})
		if index < 0 {
			state.Places = append(state.Places, place{Repository: item.repository.Name, Path: component.Path, FirstSeen: now})
			index = len(state.Places) - 1
		}
		p := &state.Places[index]
		if !p.open() { // it came back
			*p = place{Repository: p.Repository, Path: p.Path, FirstSeen: now}
		}
		p.Component, p.Fixed = component.String(), item.finding.FixedVersion
		p.Priority, p.Why, p.OnlyInTools = item.decision.Priority, item.decision.Why, triage.OnlyInTools(item.finding)
		key := item.repository.Name + "\x00" + component.Ecosystem + "\x00" + component.Name
		if made := pullRequests[key]; made.URL != "" {
			p.PullRequest, p.ChecksFail = made.URL, made.ChecksFail
		}
		p.schedule(t.Config.Tracker.Deadlines.Days(p.Priority, triage.Attacked(item.finding)), now)
		if made := workarounds[key+"\x00"+advisory.ID]; made.URL != "" {
			p.Workaround, p.Change = made.URL, ""
		} else if made.Change != "" {
			p.Workaround, p.Change = "", made.Change
		}
		state.keep(item.repository.Name, component, item.answer)
	}
	for _, id := range slices.Sorted(maps.Keys(records)) {
		if !slices.Contains(order, id) {
			order = append(order, id)
		}
	}
	return order
}

// resolve closes what a repository no longer has, or what a person accepted.
func (t *Tracker) resolve(records map[string]*record, repository *bundle.Repository, now time.Time) {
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
func latest(state *record, repository *bundle.Repository, finding model.Finding) *answer {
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
