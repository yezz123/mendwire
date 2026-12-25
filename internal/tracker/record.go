package tracker

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/report"
	"github.com/yezz123/mendwire/internal/triage"
)

// record is the state of one vulnerability, kept in its issue. Its JSON names
// must not change, because Mendwire still has to read the issues that exist.
type record struct {
	ID        string         `json:"id"`
	Severity  model.Severity `json:"severity"`
	Summary   string         `json:"summary"`
	URL       string         `json:"url,omitempty"`
	Briefing  string         `json:"briefing,omitempty"`
	Exploited string         `json:"exploited,omitempty"` // the day CISA listed it
	Published time.Time      `json:"published,omitzero"`
	Places    []place        `json:"projects"`
	Answers   []answer       `json:"answers,omitempty"`
	// Corrected has an entry for each answer that a person corrected.
	Corrected []said `json:"corrected,omitempty"`

	// corrections holds the comments of people. They are read from GitHub each time,
	// because whoever can change the text of an issue is not always who may decide.
	corrections []Correction
	// waits says that they could not be read, so the issue stays as it is.
	waits bool
}

// place is one component in one file of a repository.
type place struct {
	Repository string    `json:"repository"`
	Component  string    `json:"component"`
	Path       string    `json:"path"`
	Fixed      string    `json:"fixed,omitempty"`
	FirstSeen  time.Time `json:"first_seen"`
	ResolvedAt time.Time `json:"resolved_at,omitzero"`
	// Run is when the run began that last changed the issue, if it checked the
	// repository. GitHub can repeat the job that publishes the results of an
	// earlier one. Those count for nothing then, also when the newer run could
	// only check the project's own files.
	Run         time.Time `json:"run,omitzero"`
	PullRequest string    `json:"pull_request,omitempty"`
	// ChecksFail says that the project's own CI fails on the pull request.
	ChecksFail bool `json:"checks_fail,omitempty"`
	// Due is the last day to resolve it, and Days is how long that priority
	// allows.
	Due  time.Time `json:"due,omitzero"`
	Days int       `json:"days,omitempty"`
	// Accepted is why the configuration ignores the vulnerability here.
	Accepted string `json:"accepted,omitempty"`

	Priority model.Severity `json:"priority,omitempty"`
	Why      string         `json:"why,omitempty"`
	// Workaround links to the pull request with a temporary change, and Change
	// is its text when there is no pull request.
	Workaround string `json:"workaround,omitempty"`
	Change     string `json:"change,omitempty"`
	// OnlyInTools marks a component that only development tools use.
	OnlyInTools bool `json:"only_in_tools,omitempty"`
	// Unassigned says that the project's owner had no access to the tracker, so
	// the next run looks again.
	Unassigned bool `json:"unassigned,omitempty"`
}

// answer is what the agent found out about one repository.
type answer struct {
	Repository string `json:"repository"`
	// Commit is the version of the code that the agent read.
	Commit string `json:"commit"`
	triage.Answer
}

func (p *place) open() bool { return p.ResolvedAt.IsZero() }

// changedSince reports whether the place opened or closed after a run began. Then
// the run cannot say otherwise. This also covers what changed without a run in
// the record: a request, or a run of an earlier version of Mendwire.
func (p *place) changedSince(started, now time.Time) bool {
	changed := p.FirstSeen
	if !p.open() {
		changed = p.ResolvedAt
	}
	return isLater(changed, started, now)
}

// isLater reports whether something happened after a run began. A time in the
// future comes from a wrong clock, and would count for years.
func isLater(at, started, now time.Time) bool { return at.After(started) && !at.After(now) }

// byHand reports whether only a person can change the file, as in .github. No
// update of Mendwire does.
func (p *place) byHand() bool { return len(bundle.Protected([]string{p.Path})) > 0 }

// schedule sets the deadline. When something becomes more urgent, its new time
// starts now. When it becomes less urgent, its time counts from the first day.
func (p *place) schedule(days int, now time.Time) {
	today := now.Truncate(24 * time.Hour)
	switch {
	case days == 0:
		p.Due = time.Time{}
	case days == p.Days:
	case p.Due.IsZero():
		p.Due = today.AddDate(0, 0, days)
	case days < p.Days:
		if due := today.AddDate(0, 0, days); due.Before(p.Due) {
			p.Due = due
		}
	default:
		if due := p.FirstSeen.Truncate(24*time.Hour).AddDate(0, 0, days); due.After(p.Due) {
			p.Due = due
		}
	}
	p.Days = days
}

// late returns how many days ago the deadline was, or 0.
func (p *place) late(now time.Time) int {
	if !p.open() || p.Due.IsZero() {
		return 0
	}
	return max(0, int(now.Truncate(24*time.Hour).Sub(p.Due).Hours()/24))
}

func (r *record) open() bool {
	return slices.ContainsFunc(r.Places, func(p place) bool { return p.open() })
}

// urgent returns the place with the highest priority. Resolved ones only count
// when nothing is open.
func (r *record) urgent() place {
	var most place
	for i, p := range r.Places {
		if i == 0 || p.open() && !most.open() || p.open() == most.open() && p.Priority > most.Priority {
			most = p
		}
	}
	return most
}

// onlyInTools reports whether no open place runs the component.
func (r *record) onlyInTools() bool {
	return !slices.ContainsFunc(r.Places, func(p place) bool { return p.open() && !p.OnlyInTools })
}

// counts reports whether the package that an answer is about is still open.
func (r *record) counts(a answer) bool {
	return slices.ContainsFunc(r.Places, func(p place) bool {
		return p.open() && p.Repository == a.Repository && nameOf(p.Component) == a.Package
	})
}

// unconfirmed reports whether the agent has called an open place safe, which a
// person has to confirm.
func (r *record) unconfirmed() bool {
	return slices.ContainsFunc(r.Answers, func(a answer) bool { return a.Verdict == triage.NotAffected && r.counts(a) })
}

// update takes over what the sources say about the vulnerability now.
func (r *record) update(advisory model.Advisory) {
	r.Severity, r.Summary, r.URL = advisory.Severity, report.Shorten(advisory.Summary, maxSummary), advisory.URL
	r.Briefing, r.Published = advisory.Briefing, advisory.Published
	r.Exploited = ""
	if advisory.Exploited != nil {
		r.Exploited = cmp.Or(advisory.Exploited.Added, "an unknown day")
	}
}

// attacked reports whether attackers are known to use the vulnerability.
func (r *record) attacked() bool { return r.Exploited != "" || r.Briefing != "" }

// rename gives the vulnerability another ID, also in the answers about it.
func (r *record) rename(id string) {
	r.ID = id
	for i := range r.Answers {
		r.Answers[i].Vulnerability = id
	}
}

// find returns the place of a component, whatever its version is, or nil. The
// record can be nil too.
func (r *record) find(repository string, component model.Component) *place {
	if r == nil {
		return nil
	}
	index := slices.IndexFunc(r.Places, func(p place) bool {
		return p.Repository == repository && p.Path == component.Path && nameOf(p.Component) == component.Name
	})
	if index < 0 {
		return nil
	}
	return &r.Places[index]
}

// seen returns the place of a component, and starts it afresh when it is new or
// came back.
func (r *record) seen(repository string, component model.Component, now time.Time) *place {
	fresh := place{Repository: repository, Path: component.Path, FirstSeen: now}
	p := r.find(repository, component)
	if p == nil {
		p = r.moved(repository, component, now)
	}
	switch {
	case p == nil:
		r.Places = append(r.Places, fresh)
		p = &r.Places[len(r.Places)-1]
	case !p.open():
		fresh.Run = p.Run
		*p = fresh
	}
	p.Component = component.String() // its version can change
	return p
}

// moved returns the place of a component that left its file in this run, or nil.
// The project has only moved the file then, so the place goes on in the new one.
func (r *record) moved(repository string, component model.Component, now time.Time) *place {
	index := slices.IndexFunc(r.Places, func(p place) bool {
		return p.Repository == repository && nameOf(p.Component) == component.Name && p.ResolvedAt.Equal(now) && p.Accepted == ""
	})
	if index < 0 {
		return nil
	}
	p := &r.Places[index]
	p.Path, p.ResolvedAt = component.Path, time.Time{}
	return p
}

// keep stores the answer about a component, or removes an outdated one.
func (r *record) keep(repository string, component model.Component, found *answer) {
	about := func(a answer) bool {
		return a.Repository == repository && a.Package == component.Name && a.Ecosystem == component.Ecosystem
	}
	index := slices.IndexFunc(r.Answers, about)
	switch {
	case found == nil:
		r.Answers = slices.DeleteFunc(r.Answers, about)
	case index < 0:
		r.Answers = append(r.Answers, *found)
	default:
		r.Answers[index] = *found
	}
}

func nameOf(component string) string {
	if i := strings.LastIndex(component, "@"); i > 0 {
		return component[:i]
	}
	return component
}
