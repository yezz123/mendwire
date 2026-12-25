package dashboard

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/yezz123/mendwire/internal/access"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/journal"
)

const (
	fresh = time.Minute // how long an answer about GitHub is good
	again = 5 * time.Second
)

// Source is where the page and the terminal get what they show. When they share
// one, both say the same, and GitHub is asked only once.
type Source struct {
	Reader *journal.Reader
	Config config.Config
	// Access looks at what is missing, and Keys opens GitHub. Both start from
	// nothing each time, because a person may have logged in since.
	Access func(context.Context) []access.Item
	Keys   func() *access.Keys

	access    cached[[]access.Item]
	hub       cached[Hub]
	elsewhere elsewhere
}

// Runs returns the commands of the journal and those in workflows on GitHub, the
// newest first. It also says what is missing of the latter.
func (s *Source) Runs() (runs []journal.Run, missing []string, err error) {
	runs, err = s.Reader.Runs(time.Now())
	if err != nil {
		return nil, nil, err
	}
	there, missing := s.onGitHub()
	return byTime(append(runs, there...)), missing, nil
}

func byTime(runs []journal.Run) []journal.Run {
	slices.SortStableFunc(runs, func(a, b journal.Run) int { return b.Started.Compare(a.Started) })
	return runs
}

// split parts the commands of this computer from the others. What comes from a
// workflow must not push out what happened here, or say that it is old.
func split(runs []journal.Run) (here, there []journal.Run) {
	for _, run := range runs {
		if run.Place == nil {
			here = append(here, run)
		} else {
			there = append(there, run)
		}
	}
	return here, there
}

// Items says what Mendwire can reach. The answer is up to a minute old, unless a
// person wants a new one. It goes on when the person has left, because the next
// one who asks gets what it finds.
func (s *Source) Items(ctx context.Context, anew bool) []access.Item {
	return s.access.get(age(anew), func() []access.Item { return s.Access(context.WithoutCancel(ctx)) })
}

// OnGitHub says what is open on GitHub, and is as old as Items.
func (s *Source) OnGitHub(ctx context.Context, anew bool) Hub {
	if anew {
		s.elsewhere.expire()
	}
	return s.hub.get(age(anew), func() Hub { return ask(context.WithoutCancel(ctx), s.Keys(), s.Config) })
}

func age(anew bool) time.Duration {
	if anew {
		return again
	}
	return fresh
}

// cached keeps an answer that takes a while. Only one request at a time asks for
// a new one, and the others wait for it.
type cached[T any] struct {
	mu    sync.Mutex
	value T
	at    time.Time
}

func (c *cached[T]) get(age time.Duration, find func() T) T {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.at.IsZero() || time.Since(c.at) > age {
		c.value, c.at = find(), time.Now()
	}
	return c.value
}

// Line is a message, and the command that it comes from.
type Line struct {
	Run     string `json:"run"`
	Command string `json:"command"`
	// Place is as in journal.Run.
	Place *journal.Place `json:"place,omitempty"`
	journal.LogLine
}

// Lines returns the messages of all commands, the newest first.
func Lines(runs []journal.Run) []Line {
	here, there := split(runs)
	lines := append(newest(here), newest(there)...)
	slices.SortStableFunc(lines, latest)
	return lines
}

func latest(a, b Line) int { return b.Time.Compare(a.Time) }

func newest(runs []journal.Run) []Line {
	lines := []Line{}
	for _, run := range runs {
		for _, line := range run.Logs {
			lines = append(lines, Line{run.ID, run.Start.Command, run.Place, line})
		}
		if len(lines) >= maxLogs {
			break // the runs before this one are older
		}
	}
	slices.SortStableFunc(lines, latest)
	return lines[:min(len(lines), maxLogs)]
}
