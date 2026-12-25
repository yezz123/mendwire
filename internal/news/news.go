package news

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/inventory"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/parallel"
	"github.com/yezz123/mendwire/internal/scan"
)

// atOnce is how many repositories are compared at the same time.
const atOnce = 8

// Host tells what was pushed to a repository. A github.Client does.
type Host interface {
	// LastCommit returns the newest commit of a branch. Without a name, it is the
	// default branch.
	LastCommit(ctx context.Context, repository, branch string) (string, error)
	// FilesBetween returns the files that differ between two commits. It is not
	// complete when nobody can tell, such as after a forced push.
	FilesBetween(ctx context.Context, repository, from, to string) (files []string, complete bool, err error)
}

// Looker looks for news.
type Looker struct {
	Config config.Config
	Engine *scan.Engine
	// Severity is the rating from which on a new vulnerability counts. One that
	// attackers use, or that nobody has rated, always does.
	Severity model.Severity
	// Host, when set, makes a push count that changes what a project uses.
	Host Host
	Now  func() time.Time
}

// Item is what is new about one repository.
type Item struct {
	Repository string
	Findings   []Finding
	// Files were changed by a push, and say what the project uses.
	Files []string
	// Moved says that the branch has changed, and nobody can tell which files.
	Moved bool
}

// Finding is a vulnerability with news about it.
type Finding struct {
	model.Finding
	Why string // in a few words
}

// News is the outcome of one look.
type News struct {
	Items []Item
	// Problems say what could not be read. With one, having no news does not mean
	// that there is none.
	Problems []string
	// Unchecked are the repositories that no run has saved yet. The run says why it
	// could not read one, so this is no problem of its own.
	Unchecked []string
	// Looked counts the repositories that were compared, and Oldest says when a run
	// has checked the first of them.
	Looked int
	Oldest time.Time
}

// Repositories returns the names of those that have news.
func (n News) Repositories() []string {
	var names []string
	for _, item := range n.Items {
		names = append(names, item.Repository)
	}
	return names
}

// Look compares the packages that the last runs found with what the sources say
// now. It adds the news to what was told, so that the next look does not find it
// again.
func (l *Looker) Look(ctx context.Context, list, told List) (News, error) {
	repositories := l.Config.Repositories
	items, entries, unchecked := make([]Item, len(repositories)), make([]Entry, len(repositories)), make([]bool, len(repositories))
	var mu sync.Mutex
	var result News
	problem := func(text string) {
		mu.Lock()
		defer mu.Unlock()
		if !slices.Contains(result.Problems, text) { // a source that is down fails for each repository
			result.Problems = append(result.Problems, text)
		}
	}
	_ = parallel.Run(ctx, len(repositories), atOnce, func(ctx context.Context, i int) error {
		name := repositories[i].Name
		items[i].Repository, entries[i] = name, told.Repositories[key(name)]
		checked, known := list.Repositories[key(name)]
		if !known {
			unchecked[i] = true
			return nil
		}
		complete := l.vulnerabilities(ctx, checked, &items[i], &entries[i], problem)
		if err := l.pushed(ctx, repositories[i], checked, &items[i], &entries[i]); err != nil {
			problem(fmt.Sprintf("%s: could not see what was pushed: %v", name, err))
		}
		if !complete {
			return nil
		}
		mu.Lock()
		defer mu.Unlock()
		result.Looked++
		if result.Oldest.IsZero() || checked.At.Before(result.Oldest) {
			result.Oldest = checked.At
		}
		return nil // what goes wrong is in the problems
	})
	if err := ctx.Err(); err != nil {
		return News{}, err // half an answer would look like a whole one
	}
	for i, item := range items {
		if unchecked[i] {
			result.Unchecked = append(result.Unchecked, item.Repository)
		}
		if len(item.Findings) > 0 || len(item.Files) > 0 || item.Moved {
			result.Items = append(result.Items, item)
		}
		told.Repositories[key(item.Repository)] = entries[i]
	}
	told.keep(repositories)
	if len(result.Unchecked) == len(repositories) {
		problem("no run has saved the packages of any repository yet, and `mendwire run --packages` does that")
	}
	slices.Sort(result.Problems)
	return result, nil
}

// vulnerabilities finds those that neither the last run nor an earlier look has
// seen. It reports whether every source has answered.
func (l *Looker) vulnerabilities(ctx context.Context, checked Entry, item *Item, told *Entry, problem func(string)) (complete bool) {
	engine := *l.Engine
	engine.Ignore = l.Config.IgnoredIn(item.Repository)
	found := engine.Scan(ctx, inventory.Result{Components: checked.Components})
	failed := slices.Concat(found.Problems, found.Undecided)
	for _, text := range failed {
		problem(text)
	}
	var open []Known // what was told before and is still there
	for _, finding := range found.Findings {
		now := knownFrom(finding)
		before := slices.Concat(checked.Known, told.Known)
		if why := l.news(finding, now, before); why != "" {
			item.Findings = append(item.Findings, Finding{finding, why})
			told.Known = append(told.Known, now)
		}
	}
	for _, known := range told.Known {
		if len(failed) > 0 || slices.ContainsFunc(found.Findings, func(finding model.Finding) bool { return known.same(knownFrom(finding)) }) {
			open = append(open, known)
		}
	}
	told.Known = open
	slices.SortStableFunc(item.Findings, func(a, b Finding) int { return model.CompareFindings(a.Finding, b.Finding) })
	return len(failed) == 0
}

// news says why somebody should act on a vulnerability now, when nobody knew that
// before. It says nothing about one without news.
func (l *Looker) news(finding model.Finding, now Known, before []Known) string {
	var seen, counted, attacked, briefed bool
	for _, known := range before {
		if known.same(now) {
			seen, counted = true, counted || known.Severity >= l.Severity
			attacked, briefed = attacked || known.Attacked, briefed || known.Briefed
		}
	}
	switch {
	case now.Attacked && !attacked && finding.Advisory.Exploited.Ransomware:
		return "attackers use it, also for ransomware"
	case now.Attacked && !attacked:
		return "attackers use it"
	case now.Briefed && !briefed:
		return "Zero Wire warns about it"
	case !seen && now.Severity == model.SeverityUnknown:
		return "it is new, and nobody has rated it"
	case now.Severity < l.Severity || counted || attacked || briefed:
		return "" // a run can know a rating from a tool that is not asked here
	case seen:
		return "it is now rated " + now.Severity.String()
	default:
		return "it is new, and rated " + now.Severity.String()
	}
}

// pushed finds out whether a push has changed what a project uses.
func (l *Looker) pushed(ctx context.Context, repository config.Repository, checked Entry, item *Item, told *Entry) error {
	if l.Host == nil || checked.Commit == "" {
		return nil
	}
	head, err := l.Host.LastCommit(ctx, repository.Name, repository.Branch)
	if err != nil {
		return err
	}
	if head == checked.Commit || head == told.Commit {
		return nil
	}
	from := checked.Commit
	if told.At.After(checked.At) { // the run for the last push has not ended yet
		from = told.Commit
	}
	files, complete, err := l.Host.FilesBetween(ctx, repository.Name, from, head)
	if err != nil {
		return err
	}
	exclude := l.Config.Reading(repository).Exclude
	item.Files = slices.DeleteFunc(files, func(file string) bool { return !inventory.Declares(file, exclude) })
	item.Moved = !complete && len(item.Files) == 0
	told.Commit, told.At = head, l.Now().UTC()
	return nil
}

// Command returns the command that looks into the news, or nothing without news.
func (n News) Command() string {
	if len(n.Items) == 0 {
		return ""
	}
	return "mendwire run --repository " + strings.Join(n.Repositories(), ",")
}
