package dashboard

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/journal"
	"github.com/yezz123/mendwire/internal/parallel"
	"github.com/yezz123/mendwire/internal/report"
)

// The names under which a workflow keeps its journals. A run can keep a name only
// once, and its second job needs another one.
var artifacts = []string{"mendwire-journal", "mendwire-journal-publish"}

// The code of a project can write into a journal of a workflow. So there is a
// limit for everything.
const (
	often      = 5 * time.Minute     // how long the list of the journals is good
	oldest     = 90 * 24 * time.Hour // as long as the journals of this computer
	longest    = 7 * 24 * time.Hour  // far more than a job takes
	maxKept    = 100                 // artifacts
	maxFiles   = 10                  // journals in one of them
	maxArchive = 8 << 20             // bytes of one, as it comes
	maxJournal = 8 << 20             // bytes of one, unpacked
	maxAll     = 32 << 20            // bytes of all, unpacked
)

// elsewhere has the commands that ran in workflows on GitHub. They stay in memory,
// apart from what this computer wrote.
type elsewhere struct {
	mu    sync.Mutex
	busy  bool
	asked time.Time
	last  loaded
}

// loaded is what one look at GitHub brought.
type loaded struct {
	runs    []journal.Run
	missing []string
	known   map[int64]kept // by the id of the artifact, which never changes
}

// kept is what is in one artifact.
type kept struct {
	runs    []journal.Run
	size    int
	problem error
}

// onGitHub returns the commands in workflows, as far as they are known, and what
// is missing. Asking takes a while. Nobody waits for that, and a later answer has
// the rest.
func (s *Source) onGitHub() ([]journal.Run, []string) {
	e := &s.elsewhere
	e.mu.Lock()
	defer e.mu.Unlock()
	if s.Config.Tracker.Repository != "" && !e.busy && time.Since(e.asked) > often {
		e.busy = true
		last := e.last
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), often)
			defer cancel()
			next := s.fetch(ctx, last, time.Now())
			e.mu.Lock()
			defer e.mu.Unlock()
			e.busy, e.asked, e.last = false, time.Now(), next
		}()
	}
	return e.last.runs, e.last.missing
}

// expire makes the next answer a new one.
func (e *elsewhere) expire() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.asked = time.Time{}
}

// fetch loads the journals that are not known yet. When GitHub does not answer,
// those from the last time stay.
func (s *Source) fetch(ctx context.Context, last loaded, now time.Time) loaded {
	name := s.Config.Tracker.Repository
	client := client(ctx, s.Keys(), name)
	found, more, err := journalsOf(ctx, client, name, now)
	if err != nil {
		last.missing = []string{fmt.Sprintf("The newest runs in the workflows of %s are missing: %v", name, err)}
		return last
	}
	all := make([]kept, len(found))
	_ = parallel.Run(ctx, len(found), atOnce, func(ctx context.Context, i int) error {
		if old, ok := last.known[found[i].ID]; ok {
			all[i] = old
			return nil
		}
		all[i] = fromArtifact(ctx, client, name, found[i])
		return nil
	})

	next := loaded{known: make(map[int64]kept, len(found))}
	size, broken := 0, 0
	for i, one := range all { // the newest first
		if one.problem != nil {
			if broken++; broken == 1 {
				next.missing = append(next.missing, fmt.Sprintf("The journal of %s cannot be read: %v", address(name, found[i]), one.problem))
			}
		}
		if size += one.size; size > maxAll {
			more, one.runs = true, nil // only its size is known from now on
		}
		if one.problem == nil || errors.Is(one.problem, errBroken) { // anything else may work the next time
			next.known[found[i].ID] = one
		}
		next.runs = append(next.runs, one.runs...)
	}
	if broken > 1 {
		next.missing = append(next.missing, fmt.Sprintf("%s more cannot be read.", report.Count(broken-1, "journal")))
	}
	if more {
		next.missing = append(next.missing, fmt.Sprintf("Only the newest journals of the workflows of %s are here, so older work and its cost are missing.", name))
	}
	return next
}

// journalsOf lists the journals that workflows of a repository kept, the newest
// first, and reports whether there are more. In a public repository Mendwire keeps
// none, so one that is there comes from somebody else.
func journalsOf(ctx context.Context, client *github.Client, name string, now time.Time) (found []github.Artifact, more bool, err error) {
	repository, err := client.Repository(ctx, name)
	if err != nil || !repository.Private {
		return nil, false, err
	}
	for _, artifact := range artifacts {
		some, rest, err := client.Artifacts(ctx, name, artifact)
		if err != nil {
			return nil, false, err
		}
		found, more = append(found, some...), more || rest
	}
	found = slices.DeleteFunc(found, func(a github.Artifact) bool {
		return a.Expired || a.FromFork() || now.Sub(a.CreatedAt) > oldest
	})
	slices.SortStableFunc(found, func(a, b github.Artifact) int { return b.CreatedAt.Compare(a.CreatedAt) })
	return found[:min(len(found), maxKept)], more || len(found) > maxKept, nil
}

func address(repository string, artifact github.Artifact) string {
	return fmt.Sprintf("https://github.com/%s/actions/runs/%d", repository, artifact.Run.ID)
}

// errBroken marks an artifact that will never be good.
var errBroken = errors.New("it is broken")

func fromArtifact(ctx context.Context, client *github.Client, repository string, artifact github.Artifact) kept {
	if artifact.Size > maxArchive {
		return kept{problem: fmt.Errorf("%w, because it is larger than %d MB", errBroken, maxArchive>>20)}
	}
	data, err := client.Archive(ctx, repository, artifact.ID)
	if err != nil {
		return kept{problem: err}
	}
	return unpack(data, artifact.CreatedAt, fmt.Sprintf("github-%d", artifact.ID), journal.Place{Repository: repository, URL: address(repository, artifact)})
}

// unpack reads the journals in an archive, without writing anything to the disk.
func unpack(data []byte, created time.Time, id string, place journal.Place) (all kept) {
	archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return kept{problem: fmt.Errorf("%w: %w", errBroken, err)}
	}
	files := slices.DeleteFunc(archive.File, func(f *zip.File) bool { return !f.Mode().IsRegular() || !journal.Named(f.Name) })
	if len(files) == 0 {
		return kept{problem: fmt.Errorf("%w, because no journal is in it", errBroken)}
	}
	left := &io.LimitedReader{N: maxJournal}
	for i, file := range files[:min(len(files), maxFiles)] {
		text, err := file.Open()
		if err != nil {
			all.problem = fmt.Errorf("%w: %w", errBroken, err)
			continue
		}
		left.R = text
		run, err := journal.Read(left, fmt.Sprintf("%s-%d", id, i+1), place, created.Add(-longest), created.Add(time.Hour))
		_ = text.Close()
		if err != nil {
			all.problem = fmt.Errorf("%w: %w", errBroken, err)
			continue
		}
		run.Cut = run.Cut || left.N <= 0
		all.runs = append(all.runs, run)
	}
	if len(files) > maxFiles {
		all.problem = fmt.Errorf("%w, because it has more than %d journals", errBroken, maxFiles)
	}
	all.size = maxJournal - int(left.N)
	return all
}
