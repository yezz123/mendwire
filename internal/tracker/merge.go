package tracker

import (
	"cmp"
	"maps"
	"slices"
	"time"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/publish"
	"github.com/yezz123/mendwire/internal/scan"
	"github.com/yezz123/mendwire/internal/triage"
)

// current is one finding of this run, and what follows from it.
type current struct {
	repository string
	finding    model.Finding
	answer     *answer // nil without one
	decision   triage.Decision
}

// place names the row of a finding. The version is not part of it, because it
// changes, and because a file can hold several.
func (c current) place() [4]string {
	return [4]string{c.finding.Advisory.ID, c.repository, c.finding.Component.Path, c.finding.Component.Name}
}

// topic names what the agent's answer about a finding is about.
func (c current) topic() [4]string {
	return [4]string{c.finding.Advisory.ID, c.repository, c.finding.Component.Ecosystem, c.finding.Component.Name}
}

// withoutLate leaves out the projects that a newer run knows more about, as one
// of their places in the issues shows. It also returns their names.
func (t *Tracker) withoutLate(results bundle.Bundle, places []place) (rest bundle.Bundle, late map[string]bool) {
	late = map[string]bool{}
	now := t.Now()
	for _, p := range places {
		if isLater(p.Run, results.StartedAt, now) {
			late[p.Repository] = true
		}
	}
	results.Repositories = slices.DeleteFunc(slices.Clone(results.Repositories), func(repository bundle.Repository) bool {
		if late[repository.Name] {
			t.Log.Warn("a newer run has already changed the issues about this project", "repository", repository.Name)
		}
		return late[repository.Name]
	})
	return results, late
}

// merge updates the records with new results and returns the IDs in the order
// to handle them. Projects that could not be checked keep their state.
func (t *Tracker) merge(records map[string]*record, results bundle.Bundle, published []publish.Result, now time.Time) []string {
	var found []current
	for _, repository := range results.Repositories {
		if !repository.Complete() {
			continue
		}
		repository.Scan.Findings = slices.DeleteFunc(attacked(records, repository.Scan), func(finding model.Finding) bool {
			p := records[finding.Advisory.ID].find(repository.Name, finding.Component)
			return p != nil && !p.open() && p.changedSince(results.StartedAt, now)
		})
		resolve(records, repository, results.StartedAt, now)
		found = append(found, t.findings(records, repository, now)...)
	}
	slices.SortStableFunc(found, compareCurrent)
	answers := answersIn(found)

	var order []string
	for _, item := range onePerPlace(found) {
		advisory, component := item.finding.Advisory, item.finding.Component
		if records[advisory.ID] == nil {
			records[advisory.ID] = &record{ID: advisory.ID}
		}
		state := records[advisory.ID]
		if !slices.Contains(order, advisory.ID) {
			order = append(order, advisory.ID)
			state.update(advisory)
		}
		state.keep(item.repository, component, answers[item.topic()])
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

// attacked returns the findings of a scan. When it could not read the list of
// vulnerabilities that attackers use, what the issues say about that still counts.
func attacked(records map[string]*record, found scan.Result) []model.Finding {
	findings := slices.Clone(found.Findings)
	if len(found.Undecided) == 0 {
		return findings
	}
	for i := range findings {
		advisory := &findings[i].Advisory
		if known := records[advisory.ID]; advisory.Exploited == nil && known != nil && known.Exploited != "" {
			advisory.Exploited = &model.Exploited{Added: known.Exploited}
		}
	}
	return findings
}

// followIDs moves a record when its vulnerability has a better known ID now, as
// when a GHSA gets a CVE number. Its issue and its deadlines stay then. An
// advisory can also name several CVEs, and each of them has an issue of its own.
func followIDs(known map[string]*github.Issue, records map[string]*record, results bundle.Bundle) {
	found := advisories(results)
	inUse := map[string]bool{}
	for _, advisory := range found {
		inUse[advisory.ID] = true
	}
	for _, advisory := range found {
		id := advisory.ID
		for _, alias := range advisory.FormerIDs() {
			if records[id] == nil && records[alias] != nil && !inUse[alias] {
				records[alias].rename(id)
				records[id], known[id] = records[alias], known[alias]
				delete(records, alias)
				delete(known, alias)
			}
		}
	}
}

// advisories lists what the projects have, with what the configuration accepts.
func advisories(results bundle.Bundle) []model.Advisory {
	var all []model.Advisory
	for _, repository := range results.Repositories {
		if !repository.Complete() {
			continue
		}
		for _, finding := range repository.Scan.Findings {
			all = append(all, finding.Advisory)
		}
		for _, ignored := range repository.Scan.Ignored {
			all = append(all, ignored.Advisory)
		}
	}
	return all
}

// compareCurrent puts the most urgent findings first. Among equally urgent ones,
// what a project runs comes before what only its tools have.
func compareCurrent(a, b current) int {
	inTools := func(item current) int {
		if triage.OnlyInTools(item.finding) {
			return 1
		}
		return 0
	}
	return cmp.Or(
		cmp.Compare(b.decision.Priority, a.decision.Priority),
		inTools(a)-inTools(b),
		triage.Compare(a.finding, b.finding, a.decision.Priority, b.decision.Priority),
	)
}

// answersIn returns the answers by what they are about. A project can have
// several versions of a package, and one of them may have no answer.
func answersIn(found []current) map[[4]string]*answer {
	answers := map[[4]string]*answer{}
	for _, item := range found {
		if answers[item.topic()] == nil {
			answers[item.topic()] = item.answer
		}
	}
	return answers
}

// onePerPlace keeps the first finding of each place. The most urgent version of
// a package decides what its row says.
func onePerPlace(found []current) []current {
	seen := map[[4]string]bool{}
	return slices.DeleteFunc(found, func(item current) bool {
		known := seen[item.place()]
		seen[item.place()] = true
		return known
	})
}

// findings lists what needs an issue in a repository, and what has one.
func (t *Tracker) findings(records map[string]*record, repository bundle.Repository, now time.Time) []current {
	shows := t.Config.Triage.Mode.Shows()
	var answers []triage.Answer
	if shows {
		answers = repository.Triage.Answers
	}
	wanted := triage.Urgent(repository.Scan, answers, t.Config.Threshold(), t.Config.IgnoreUnfixed)
	for _, finding := range repository.Scan.Findings {
		// It can be less urgent now, but its issue has to stay true. An urgent
		// one is in the list twice then, and merge keeps one for each place.
		if p := records[finding.Advisory.ID].find(repository.Name, finding.Component); p != nil && p.open() {
			wanted = append(wanted, finding)
		}
	}
	var all []current
	for _, finding := range wanted {
		item := current{repository: repository.Name, finding: finding, decision: triage.Decide(finding, nil)}
		if shows {
			item.answer = latest(records[finding.Advisory.ID], repository, finding, now)
		}
		switch {
		case records[finding.Advisory.ID].overrules(item.answer):
			item.decision = triage.Decide(finding, &triage.Answer{Verdict: triage.Affected, Reach: triage.ReachUnknown})
		case item.answer != nil:
			item.decision = triage.Decide(finding, &item.answer.Answer)
		}
		all = append(all, item)
	}
	return all
}

// link takes over what this run has published. An update is for every
// vulnerability of a package that has one, except in files that only a person can
// change, and a workaround is for one.
func (p *place) link(published []publish.Result, finding model.Finding) {
	hasUpdate := scan.HasUpdate(finding) && !p.byHand()
	if !hasUpdate {
		p.PullRequest, p.ChecksFail = "", false
	}
	for _, made := range published {
		about := made.Repository == p.Repository && made.Ecosystem == finding.Component.Ecosystem && made.Package == finding.Component.Name
		switch {
		case !about:
		case made.Workaround == finding.Advisory.ID:
			p.linkWorkaround(made)
		case made.Workaround == "" && hasUpdate:
			p.linkUpdate(made, finding)
		}
	}
}

// forget drops the links to updates that a run did not look after, for example
// because the vulnerability is not urgent any more. Nobody would notice when a
// person closes one of them.
func forget(records map[string]*record, results bundle.Bundle, now time.Time) {
	type update struct{ repository, name string }
	known, updates := map[string]bool{}, map[update]bool{}
	for _, repository := range results.Repositories {
		known[repository.Name] = repository.Complete()
		for _, item := range repository.Fixes {
			if !item.Plan.Workaround {
				updates[update{repository.Name, item.Plan.Name}] = true
			}
		}
	}
	for _, state := range records {
		for i := range state.Places {
			p := &state.Places[i]
			looked := known[p.Repository] && !p.changedSince(results.StartedAt, now)
			if p.open() && looked && !updates[update{p.Repository, nameOf(p.Component)}] {
				p.PullRequest, p.ChecksFail = "", false
			}
		}
	}
}

// linkUpdate keeps the link when the run has no news.
func (p *place) linkUpdate(made publish.Result, finding model.Finding) {
	switch {
	case made.Closed || made.Open != nil && !made.Open.Fixes(finding):
		p.PullRequest, p.ChecksFail = "", false
	case made.URL != "":
		p.PullRequest, p.ChecksFail = made.URL, made.ChecksFail
	}
}

func (p *place) linkWorkaround(made publish.Result) {
	switch {
	case made.Closed:
		p.Workaround = ""
	case made.URL != "":
		p.Workaround, p.Change = made.URL, ""
	case made.Change != "":
		p.Workaround, p.Change = "", made.Change
	}
}

// resolve closes each place that a repository no longer has, or that a person
// accepted.
func resolve(records map[string]*record, repository bundle.Repository, started, now time.Time) {
	present, accepted := map[*place]bool{}, map[*place]string{}
	for _, finding := range repository.Scan.Findings {
		present[records[finding.Advisory.ID].find(repository.Name, finding.Component)] = true
	}
	for _, ignored := range repository.Scan.Ignored {
		accepted[records[ignored.Advisory.ID].find(repository.Name, ignored.Component)] = ignored.Reason
	}
	for _, state := range records {
		for i := range state.Places {
			p := &state.Places[i]
			if p.Repository == repository.Name && p.open() && !present[p] && !p.changedSince(started, now) {
				p.ResolvedAt, p.Accepted = now, accepted[p]
			}
		}
	}
}

// latest returns the newest answer about a finding: from this run, or the one in
// the issue, as long as it is about the same version. That one can be newer than
// what the run remembers, because a person can ask at any time.
func latest(state *record, repository bundle.Repository, finding model.Finding, now time.Time) *answer {
	var newest *answer
	if found := triage.Find(repository.Triage.Answers, finding); found != nil {
		kept := *found
		kept.Basis, kept.Proof = "", slices.Clone(found.Proof)
		for i := range kept.Proof {
			kept.Proof[i].Text = "" // the link shows it to those who may see the code
		}
		if kept.Asked.After(now) { // the other job had a wrong clock; this answer would win for years
			kept.Asked = now
		}
		newest = &answer{repository.Name, repository.Commit, kept}
	}
	if state == nil {
		return newest
	}
	for _, earlier := range state.Answers {
		about := earlier.Repository == repository.Name && earlier.Matches(finding) && slices.Contains(earlier.Versions, finding.Component.Version)
		if about && (newest == nil || earlier.Asked.After(newest.Asked) && !earlier.Asked.After(now)) {
			newest = &earlier
		}
	}
	return newest
}
