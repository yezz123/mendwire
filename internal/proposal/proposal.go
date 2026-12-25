// Package proposal finds the pull request that already proposes an update, and
// what people have decided about it. The run uses it to avoid preparing an
// update twice, and the publisher to decide between a new pull request, a change
// to the open one, and leaving it alone.
package proposal

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/fix"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/marker"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/version"
)

// Status says what to do about a proposal.
type Status int

// Statuses of a proposal.
const (
	// None means that nothing proposes the update yet.
	None Status = iota
	// Open means that a pull request is open, and only Mendwire worked on it.
	Open
	// Edited means that someone else pushed to the branch, so it is theirs now.
	Edited
	// Declined means that a person closed the pull request for this version.
	Declined
	// DeclinedPart means that a person closed one that could fix only a part.
	DeclinedPart
	// Merged means that this workaround is in the project already. The
	// vulnerability is still reported until the real update.
	Merged
)

// Settled says which decision of a person leaves nothing to do. It is empty
// without one.
func (s Status) Settled() string {
	switch s {
	case Edited:
		return "someone else has worked on the pull request"
	case Declined:
		return "a pull request for this version was closed"
	case DeclinedPart:
		return "only a part can be fixed, and a pull request for that was closed"
	case Merged:
		return "the workaround is in the project already"
	default:
		return ""
	}
}

// Record is what Mendwire remembers in the text of a pull request.
type Record struct {
	// Head is the last commit Mendwire made.
	Head string `json:"head"`
	// Base is the commit under it.
	Base string `json:"base,omitempty"`
	To   string `json:"to"`
	// Plan identifies the places and vulnerabilities the update covers.
	Plan  string `json:"plan"`
	Patch string `json:"patch"`
	// Left counts the vulnerabilities that the update could not fix yet, once
	// for each file.
	Left int `json:"left,omitempty"`
	// Files has the effect of the update on each file. It is missing when the text
	// has no room for it, and in what earlier versions of Mendwire wrote.
	Files map[string]fix.Effect `json:"files,omitempty"`

	// Run is when the run began that last changed the pull request. The results
	// of an earlier one can come later, because GitHub can repeat the job that
	// publishes them.
	Run time.Time `json:"run,omitzero"`
	// Repairs counts how often the agent changed the pull request because the
	// project's CI failed.
	Repairs int `json:"repairs,omitempty"`
	// Told is the commit whose failing checks people know about, and Drafted
	// says that Mendwire made the pull request a draft because of them. If nobody
	// was told, the draft is left from an earlier commit, or from a run that
	// stopped.
	Told    string `json:"told,omitempty"`
	Drafted bool   `json:"drafted,omitempty"`
	// Broken says that Mendwire made the pull request a draft because the
	// update breaks the project's tests.
	Broken bool `json:"broken,omitempty"`

	// Rounds counts how often the agent worked on what people asked for in the pull
	// request, and Answered has the IDs of these asks. When Mendwire makes the update
	// anew, that loses what the agent changed, so they have no answer any more.
	Rounds   int      `json:"rounds,omitempty"`
	Answered []string `json:"answered,omitempty"`

	// Last is the record of the version before. It counts until the branch is at
	// Head: an update writes the text first, and can stop before it moves the
	// branch.
	Last *Record `json:"last,omitempty"`
}

// Next starts the record of an update that a run has made.
func Next(item bundle.Fix) Record {
	next := Record{To: item.Plan.To(), Plan: ID(item.Plan), Files: item.Outcome.Files, Broken: item.Tests.Broken()}
	if item.Outcome.Status == fix.StatusPartial {
		next.Left = len(item.Outcome.Remaining)
	}
	return next
}

// Fixes reports whether a finding is gone when somebody merges the pull request.
// Without the files, it could be one of those that are left.
func (r Record) Fixes(finding model.Finding) bool {
	if r.Files == nil {
		return r.Left == 0 && version.Compare(finding.FixedVersion, r.To) <= 0
	}
	effect, changed := r.Files[finding.Component.Path]
	return changed && effect.Fixes(finding)
}

// at returns the record for a commit, if Mendwire made it.
func (r Record) at(commit string) (Record, bool) {
	last := r.Last
	r.Last = nil
	if last != nil && last.Head == commit && r.Head != commit {
		return *last, true
	}
	return r, r.Head == commit
}

// Proposal is the newest pull request for an update.
type Proposal struct {
	Status      Status
	Record      Record
	PullRequest github.PullRequest
}

// covers reports whether the pull request was made for this plan, under any ID
// that its vulnerability had.
func (r Record) covers(plan fix.Plan) bool {
	return slices.ContainsFunc(Names(plan), func(named fix.Plan) bool { return ID(named) == r.Plan })
}

// Find looks for the newest pull request made from the update's branch.
func Find(ctx context.Context, client *github.Client, repository string, plan fix.Plan) (Proposal, error) {
	for _, named := range Names(plan) {
		all, err := client.PullRequests(ctx, repository, Branch(named))
		if err != nil {
			return Proposal{}, err
		}
		if len(all) > 0 {
			return Read(all[0], plan), nil
		}
	}
	return Proposal{}, nil
}

// Read finds out what a pull request means for a plan.
func Read(pull github.PullRequest, plan fix.Plan) Proposal {
	found := Proposal{PullRequest: pull}
	known := marker.Read(pull.Body, &found.Record)
	record, ours := found.Record.at(pull.Head.SHA)
	switch {
	case pull.State == "open" && known && ours:
		found.Status, found.Record = Open, record
	case pull.State == "open":
		found.Status = Edited
	case plan.Workaround && pull.MergedAt != nil && known && found.Record.covers(plan):
		found.Status = Merged
	case pull.MergedAt == nil && known && found.Record.To == plan.To():
		found.Status = Declined
		if found.Record.Left > 0 {
			found.Status = DeclinedPart
		}
	}
	return found
}

// Behind reports whether another attempt at the same update gets further than
// the pull request. For one that a person closed, only fixing more counts.
func (p Proposal) Behind(next Record) bool {
	switch p.Status {
	case Open:
		return next.Left < p.Record.Left || next.Left == p.Record.Left && p.Record.Broken && !next.Broken
	case DeclinedPart:
		return next.Left < p.Record.Left
	default:
		return false
	}
}

// Finished reports whether no attempt at the same update can get further.
func (p Proposal) Finished() bool { return !p.Behind(Record{}) }

// UpToDate reports whether the open pull request already covers the plan and
// can be merged.
func (p Proposal) UpToDate(ctx context.Context, client *github.Client, repository string, plan fix.Plan) (bool, error) {
	if p.Status != Open || !p.Record.covers(plan) {
		return false, nil
	}
	current, err := client.PullRequest(ctx, repository, p.PullRequest.Number)
	if err != nil {
		return false, err
	}
	// GitHub works this out in the background, so it may not be known yet.
	return current.Mergeable == nil || *current.Mergeable, nil
}

// Names returns the plan under each ID that its vulnerability had. A workaround
// is about a single one, which can get its CVE number later.
func Names(plan fix.Plan) []fix.Plan {
	all := []fix.Plan{plan}
	if !plan.Workaround {
		return all
	}
	for _, id := range plan.Findings[0].Advisory.FormerIDs() {
		older := plan
		older.Findings = slices.Clone(plan.Findings)
		for i := range older.Findings {
			older.Findings[i].Advisory.ID = id
		}
		all = append(all, older)
	}
	return all
}

// ID identifies what a plan covers. It changes when the update has to reach
// another version or another file, or when it fixes another vulnerability.
func ID(plan fix.Plan) string {
	parts := []string{plan.Ecosystem, plan.Name}
	for _, target := range plan.Targets {
		parts = append(parts, target.Path+"="+target.To)
	}
	var advisories []string
	for _, finding := range plan.Findings {
		advisories = append(advisories, finding.Advisory.ID)
	}
	if plan.Workaround {
		parts = append(parts, "workaround")
	}
	slices.Sort(advisories)
	parts = append(parts, slices.Compact(advisories)...)
	sum := sha256.Sum256(fmt.Appendf(nil, "%q", parts))
	return hex.EncodeToString(sum[:8])
}

var unsafeInBranch = regexp.MustCompile(`[^a-z0-9._-]+`)

// Branch returns the branch for an update. It does not depend on the version,
// so a newer fix updates the open pull request.
func Branch(plan fix.Plan) string {
	if plan.Workaround {
		return "mendwire/workaround/" + clean(plan.Name) + "/" + clean(plan.Findings[0].Advisory.ID)
	}
	return "mendwire/" + clean(plan.Ecosystem) + "/" + clean(plan.Name)
}

// clean makes a text safe for the name of a branch.
func clean(text string) string {
	text = strings.Trim(unsafeInBranch.ReplaceAllString(strings.ToLower(text), "-"), "-.")
	return strings.ReplaceAll(text, "..", "-")
}
