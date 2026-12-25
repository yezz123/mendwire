package tui

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/yezz123/mendwire/internal/journal"
	"github.com/yezz123/mendwire/internal/steer"
)

var (
	repairsNext = steer.Job{Kind: steer.Repair, Repository: "acme/shop", Subject: "example-large", MostUSD: 4}
	asksNext    = steer.Job{Kind: steer.Question, Repository: "acme/api", Subject: "tiny-router", MostUSD: 1}
)

// steering returns a screen where a command works, on the page of the agents. The
// journal is empty, so that only this command has agents.
func steering(t *testing.T, width, height int) *model {
	t.Helper()
	m := sample(t, width, height)
	m.hasRead(hasRead{})
	m.now = time.Now()
	m.job = &job{command: m.Commands[2], output: &output{}, control: steer.New(true), started: m.now, stop: func() {}}
	m.job.control.AskFirst(steer.Rules{Kinds: []steer.Kind{steer.Repair}, Wait: time.Hour})
	press(m, "7")
	return m
}

// allow lets a job wait for its yes, and returns what comes of it.
func allow(t *testing.T, m *model, job steer.Job) <-chan error {
	t.Helper()
	before, done := len(m.live()), make(chan error, 1)
	go func() { done <- m.job.control.Allow(t.Context(), job) }()
	for len(m.live()) == before {
		time.Sleep(time.Millisecond)
	}
	return done
}

func TestAnsweringAJob(t *testing.T) {
	t.Parallel()
	for key, want := range map[string]error{"y": nil, "n": steer.ErrNoYes} {
		m := steering(t, 130, 34)
		_, end := m.job.control.Begin(t.Context(), asksNext, 0) // it began first, and still stands below
		defer end(0, nil)
		press(m, "a")
		contains(t, m, "No job waits for your yes")
		done := allow(t, m, repairsNext)
		press(m, "1")
		m.tick(m.now)
		contains(t, m, "Repair: example-large needs your yes. Press 7, and then a", "▲ 1 for your yes")
		press(m, "7")
		m.noteUntil = time.Time{} // it covers the keys
		contains(t, m, "Needs a yes", "Repair: example-large", "acme/shop", "up to $4.00", "left", "a answer", "The tests check the change, and nothing goes to GitHub.")
		press(m, "s")
		contains(t, m, "Only an agent of a command that you started here can be stopped")
		press(m, "a")
		contains(t, m, "Repair: example-large?", "It costs up to $4.00.", "y yes, let it work", "n no, leave it out", "esc later")
		press(m, "esc")
		if m.waiting() != 1 {
			t.Fatal("later is no answer")
		}
		press(m, "a", key)
		if err := <-done; !errors.Is(err, want) {
			t.Errorf("%s: %v", key, err)
		}
		lacks(t, m, "for your yes", "Needs a yes")
	}
}

func TestAnAnswerThatComesTooLate(t *testing.T) {
	t.Parallel()
	m := steering(t, 130, 34)
	done := allow(t, m, repairsNext)
	press(m, "a")
	m.job.control.Answer(m.live()[0].ID, false)
	if err := <-done; !errors.Is(err, steer.ErrNoYes) {
		t.Error(err)
	}
	press(m, "y")
	contains(t, m, "Too late")
}

func TestStoppingOneAgent(t *testing.T) {
	t.Parallel()
	m := steering(t, 130, 34)
	first, endFirst := m.job.control.Begin(t.Context(), asksNext, 1)
	second, endSecond := m.job.control.Begin(t.Context(), repairsNext, 2)
	// The journal knows the second one better.
	state := journal.WorkState{Kind: "repair-update", Repository: "acme/shop", Subject: "example-large", Model: "test/m", Runs: "agent", Work: 2, State: journal.Running, Started: m.now}
	m.hasRead(hasRead{runs: []journal.Run{{ID: "now", Start: journal.Start{Command: "run"}, State: journal.Running, Started: m.now, Works: []journal.WorkState{state}}}})
	contains(t, m, "1 of 2", "Triage: tiny-router", "s stop this agent")
	press(m, "down", "s")
	contains(t, m, "Stop this agent?", "Repair: example-large in acme/shop", "The other agents go on.")
	press(m, "n")
	if steer.WasAsked(second) {
		t.Fatal("no is no")
	}
	press(m, "s", "y")
	contains(t, m, "It ends after its current request", "■ Stopping")
	if steer.WasAsked(first) || !steer.WasAsked(second) {
		t.Error("the wrong agent was stopped")
	}
	endSecond(1, steer.ErrStopped)
	press(m, "home", "s")
	endFirst(0, nil)
	press(m, "y")
	contains(t, m, "It has ended already")
}

func TestTellingTheLead(t *testing.T) {
	t.Parallel()
	m := steering(t, 130, 34)
	press(m, "t")
	contains(t, m, "There is no lead to tell something")
	m.noteUntil = time.Time{}
	heard := 0
	m.job.control.Listen(func() { heard++ })
	contains(t, m, "t tell the lead")
	press(m, "t", "q", "x", "backspace") // letters are letters now
	m.Update(tea.PasteMsg{Content: "uick\x1b[31m\nfirst"})
	contains(t, m, "To the lead: quick", "⏎ send")
	press(m, "enter")
	contains(t, m, "The lead reads it")
	if hints := m.job.control.Hints(); heard != 1 || len(hints) != 1 || !strings.HasPrefix(hints[0], "quick") || strings.Contains(hints[0], "\x1b") {
		t.Errorf("the lead hears %q", hints)
	}
	press(m, "t", "a", "esc", "t", "enter")
	if len(m.job.control.Hints()) != 1 {
		t.Error("something was sent that the person took back")
	}
	press(m, "t", "a")
	m.job.control.Listen(nil)
	press(m, "enter")
	contains(t, m, "The lead does not plan any more")
}

func TestAPersonAtTheKeysIsThere(t *testing.T) {
	t.Parallel()
	m := steering(t, 130, 34)
	m.job.control.AskFirst(steer.Rules{Kinds: []steer.Kind{steer.Repair}, Wait: time.Millisecond})
	if err := m.job.control.Allow(t.Context(), repairsNext); !errors.Is(err, steer.ErrNoYes) {
		t.Fatal(err)
	}
	press(m, "down")
	m.job.control.AskFirst(steer.Rules{Kinds: []steer.Kind{steer.Question}, Wait: time.Hour})
	allow(t, m, asksNext) // it never ends when the person counts as away
	if m.waiting() != 1 {
		t.Error("nobody is asked")
	}
}

// Each size shows the jobs without a line that is too long, also when a stranger
// chose the names.
func TestSteeringFillsTheScreen(t *testing.T) {
	t.Parallel()
	for _, size := range [][2]int{{1, 1}, {40, 12}, {60, 17}, {80, 24}, {126, 30}, {220, 60}} {
		m := steering(t, size[0], size[1])
		job := repairsNext
		job.Subject, job.Repository = hostile, hostile
		allow(t, m, job)
		_, end := m.job.control.Begin(t.Context(), asksNext, 0)
		defer end(0, nil)
		m.job.control.Listen(func() {})
		for _, keys := range [][]string{nil, {"enter"}, {"esc", "a"}, {"esc", "down", "s"}, {"esc", "t"}, strings.Split(strings.Repeat("ab", 200), "")} {
			press(m, keys...)
			lines := m.screen()
			if len(lines) != size[1] {
				t.Errorf("%v after %q: %d lines", size, keys, len(lines))
			}
			for _, line := range lines {
				if line.width() != size[0] || strings.ContainsAny(line.String(), "\x1b\n\u202e") {
					t.Errorf("%v after %q: a line of %d: %q", size, keys, line.width(), line.String())
				}
			}
		}
	}
}

// The control belongs to one command. The next one gets its own.
func TestEachCommandHasItsOwnControl(t *testing.T) {
	t.Parallel()
	m := sample(t, 100, 30)
	var got []*steer.Control
	m.Start = func(_ context.Context, _ []string, _ io.Writer, control *steer.Control) int {
		got = append(got, control)
		return 0
	}
	follow(m, m.start(m.Commands[0]))
	follow(m, m.start(m.Commands[0]))
	if len(got) != 2 || got[0] == got[1] || !got[0].Person() {
		t.Errorf("controls: %v", got)
	}
	press(m, "7", "a", "s", "t") // nothing works any more
	contains(t, m, "There is no lead to tell something")
}

// A workflow can work on the same job, but nobody can stop that from here.
func TestAnAgentOfAWorkflowCannotBeSteered(t *testing.T) {
	t.Parallel()
	here := []steer.Seen{{Job: repairsNext, Work: 1}}
	one := work{
		Work: 1, State: journal.Running, Repository: repairsNext.Repository, Subject: repairsNext.Subject,
		place: &journal.Place{Repository: "acme/security"},
	}
	if take(&here, one) != nil || len(here) != 1 {
		t.Error("it was taken for the job that works here")
	}
	one.place = nil
	if take(&here, one) == nil || len(here) != 0 {
		t.Error("the job that works here was not found")
	}
}
