package proposal

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"time"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/marker"
)

// Batch is what Mendwire remembers in the text of a pull request that is not about
// a package.
type Batch struct {
	// Head is the last commit Mendwire made, and Last the one before. The text
	// changes first, so an update that stops leaves the branch at Last.
	Head string `json:"head"`
	Last string `json:"last,omitempty"`
	// Changes identifies the change, for example by the files before and after.
	Changes string `json:"changes"`
	// Repairs counts the repairs of each kind in each file, so that Mendwire asks
	// only once for the same thing.
	Repairs map[string]int `json:"repairs"`
	// Plain says that the repository has no drafts.
	Plain bool      `json:"plain,omitempty"`
	Run   time.Time `json:"run,omitzero"`
}

// Made reports whether a commit is one of Mendwire's.
func (b Batch) Made(commit string) bool {
	return commit != "" && (b.Head == commit || b.Last == commit)
}

// HasNew reports whether there is a repair that another pull request did not have.
func (b Batch) HasNew(other Batch) bool {
	for name := range maps.Keys(b.Repairs) {
		if b.Repairs[name] > other.Repairs[name] {
			return true
		}
	}
	return false
}

// CodeKey names what a repair of the project's own code is about, in a Batch. It
// has no lines, because they move with every edit above them.
func CodeKey(repair bundle.CodeRepair) string {
	sum := sha256.Sum256(fmt.Appendf(nil, "%q", []string{"code", repair.Rule, repair.File}))
	return hex.EncodeToString(sum[:8])
}

// CodeBranch returns the branch for such a repair.
func CodeBranch(repair bundle.CodeRepair) string {
	return "mendwire/code/" + clean(repair.Rule) + "-" + CodeKey(repair)
}

// Earlier is the newest pull request that repairs a mistake, unless it is merged.
type Earlier struct {
	URL  string // empty when there is none
	Open bool
	// Settled says why another one is not needed. It is empty when there is work to
	// do.
	Settled string
}

// FindCode looks for the pull request that repairs the same mistake.
func FindCode(ctx context.Context, client *github.Client, repository string, repair bundle.CodeRepair) (Earlier, error) {
	pulls, err := client.PullRequests(ctx, repository, CodeBranch(repair))
	if err != nil || len(pulls) == 0 || pulls[0].MergedAt != nil {
		return Earlier{}, err
	}
	pull, last := pulls[0], Batch{}
	known := marker.Read(pull.Body, &last)
	found := Earlier{URL: pull.URL, Open: pull.State == "open"}
	more := known && Batch{Repairs: map[string]int{CodeKey(repair): len(repair.Lines)}}.HasNew(last)
	switch {
	case !found.Open && !more:
		found.Settled = "a pull request with this repair was closed"
	case found.Open && !last.Made(pull.Head.SHA):
		found.Settled = Edited.Settled()
	case found.Open && !more:
		current, err := client.PullRequest(ctx, repository, pull.Number)
		if err != nil {
			return Earlier{}, err
		}
		if current.Mergeable == nil || *current.Mergeable { // as in UpToDate
			found.Settled = "a pull request is open"
		}
	}
	return found, nil
}
