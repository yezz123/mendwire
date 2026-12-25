package dashboard

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/access"
	"github.com/yezz123/mendwire/internal/journal"
	"github.com/yezz123/mendwire/internal/report"
)

// Blocker is something that waits for a person.
type Blocker struct {
	Kind Kind `json:"kind"`
	// Stops says that work cannot go on. Otherwise it goes on without this part.
	Stops bool   `json:"stops"`
	Title string `json:"title"`
	Text  string `json:"text"`
	Fix   string `json:"fix,omitempty"`
	Link  string `json:"link,omitempty"`
	// Run is the command that it comes from.
	Run   string    `json:"run,omitempty"`
	Since time.Time `json:"since,omitzero"`
}

// Kind says where a blocker comes from.
type Kind string

// The kinds of blockers.
const (
	FromAccess     Kind = "access"
	FromRun        Kind = "run"
	FromRepository Kind = "repository"
	FromTriage     Kind = "triage"
	FromFiles      Kind = "files"
	FromUpdate     Kind = "update"
	FromPull       Kind = "pull request"
	FromWorkflow   Kind = "workflow"
)

// patience is how long a pull request may wait for a review before it counts.
const patience = 7 * 24 * time.Hour

// Blockers finds everything that waits for a person. The runs are the newest
// first, and only the last word on each thing counts. The page tells people to act
// on it, so the journals of workflows do not count: the code of a project can
// write into them. GitHub itself says which workflow failed.
func Blockers(runs []journal.Run, items []access.Item, hub Hub, now time.Time) []Blocker {
	runs, _ = split(runs)
	blockers := []Blocker{}
	for _, item := range items {
		if item.Blocks() {
			blockers = append(blockers, Blocker{Kind: FromAccess, Stops: true, Title: item.Name, Text: item.Text, Fix: item.Fix, Link: item.Link})
		}
	}
	blockers = append(blockers, fromWeaknesses(runs)...)
	blockers = append(blockers, fromRuns(runs)...)
	blockers = append(blockers, fromHub(hub, now)...)
	slices.SortStableFunc(blockers, func(a, b Blocker) int {
		if a.Stops != b.Stops {
			if a.Stops {
				return -1
			}
			return 1
		}
		return 0
	})
	return blockers
}

func fromRuns(runs []journal.Run) []Blocker {
	var blockers []Blocker
	seen := map[string]bool{}
	published := false // the newest publish came after the newest run
	for _, run := range runs {
		name := run.Start.Command + "\x00" + run.Start.Project
		if seen[name] || run.State == journal.Running {
			continue
		}
		seen[name] = true
		found := fromRepositories(run)
		if len(found) == 0 && (run.State == journal.Failed || run.State == journal.Stopped) {
			found = append(found, failed(run))
		}
		blockers = append(blockers, found...)
		switch run.Start.Command {
		case "publish":
			published = !seen["run\x00"]
			blockers = append(blockers, fromPulls(run)...)
		case "run":
			if ready := count(run.Updates, func(u journal.Update) bool { return u.Ready }); ready > 0 && !published {
				blockers = append(blockers, Blocker{
					Kind: FromUpdate, Title: report.Count(ready, "update") + " ready to publish", Run: run.ID, Since: run.Ended,
					Text: "The last run prepared them, and nothing has opened pull requests since.", Fix: "Run `mendwire publish`",
				})
			}
		}
	}
	return blockers
}

func count[T any](all []T, counts func(T) bool) int {
	return len(slices.DeleteFunc(slices.Clone(all), func(item T) bool { return !counts(item) }))
}

func failed(run journal.Run) Blocker {
	blocker := Blocker{
		Kind: FromRun, Stops: true, Title: "mendwire " + strings.TrimSpace(run.Start.Command+" "+run.Start.Project), Run: run.ID, Since: run.Ended,
		Text: cmp.Or(run.Error, "It failed without a reason."), Fix: "Read its log, and start it again",
	}
	if run.State == journal.Stopped {
		blocker.Text = "It was stopped before it was done."
	}
	return blocker
}

// fromRepositories finds what a run could not do.
func fromRepositories(run journal.Run) []Blocker {
	var blockers []Blocker
	for _, repository := range run.Repositories {
		blocker := Blocker{Title: repository.Name, Run: run.ID, Since: run.Ended}
		switch {
		case repository.Error != "":
			blocker.Kind, blocker.Stops, blocker.Text, blocker.Fix = FromRepository, true, repository.Error, "Mendwire could not check it at all"
			blockers = append(blockers, blocker)
			continue
		case len(repository.Problems) > 0:
			blocker.Kind, blocker.Text, blocker.Fix = FromRepository, strings.Join(repository.Problems, "; "), "Only a part of it was checked"
			blockers = append(blockers, blocker)
		}
		if repository.Waiting > 0 {
			blocker.Kind, blocker.Text = FromTriage, report.Count(repository.Waiting, "question")+" without an answer"
			blocker.Fix = "The next run asks again. If they stay, raise triage.max_budget_usd"
			blockers = append(blockers, blocker)
		}
	}
	for _, update := range run.Updates {
		broken := update.TestsAfter == "failed" && update.TestsBefore != "failed"
		if !broken && update.Status != "failed" && update.Status != "unsupported" {
			continue
		}
		blockers = append(blockers, Blocker{
			Kind: FromUpdate, Title: update.Repository + ": " + strings.TrimSpace(update.Package+" "+update.To), Run: run.ID, Since: run.Ended,
			Text: cmp.Or(update.Reason, "The update did not work."), Fix: "Make this update by hand, or let the agent repair it",
		})
	}
	return blockers
}

func fromPulls(run journal.Run) []Blocker {
	var blockers []Blocker
	for _, pull := range run.Pulls {
		if pull.Status == "failed" {
			blockers = append(blockers, Blocker{
				Kind: FromPull, Stops: true, Title: pull.Repository + ": " + pull.Package, Text: pull.Reason, Link: link(pull.URL), Run: run.ID, Since: run.Ended,
				Fix: "Check the access, and run `mendwire publish` again",
			})
		}
	}
	return blockers
}

func fromHub(hub Hub, now time.Time) []Blocker {
	var blockers []Blocker
	for _, pull := range hub.Pulls {
		blocker := Blocker{Kind: FromPull, Title: fmt.Sprintf("%s#%d", pull.Repository, pull.Number), Link: pull.URL, Since: pull.Created}
		switch {
		case pull.Checks == ChecksFailed:
			blocker.Text, blocker.Fix = "Its checks fail: "+pull.Title, "Read the log of the checks"
		case !pull.Draft && pull.Checks != ChecksRunning && now.Sub(pull.Created) > patience:
			blocker.Text, blocker.Fix = "It waits for a review: "+pull.Title, "Merge it or close it"
		default:
			continue
		}
		blockers = append(blockers, blocker)
	}
	seen := map[string]bool{}
	for _, run := range hub.Workflows {
		if seen[run.Name] || run.State == ChecksRunning || run.State == ChecksNone {
			continue
		}
		seen[run.Name] = true
		if run.State == ChecksFailed {
			blockers = append(blockers, Blocker{
				Kind: FromWorkflow, Stops: true, Title: run.Repository + ": " + run.Name, Text: "The last run of this workflow failed.",
				Fix: "Read its log on GitHub", Link: run.URL, Since: run.Ended,
			})
		}
	}
	return blockers
}
