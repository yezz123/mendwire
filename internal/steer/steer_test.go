package steer

import (
	"context"
	"errors"
	"math"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

var (
	repair   = Job{Kind: Repair, Repository: "acme/shop", Subject: "next", MostUSD: 4}
	question = Job{Kind: Question, Repository: "acme/shop", Subject: "next", MostUSD: 1}
)

// watched returns a control with a person, where repairs need a yes.
func watched() *Control {
	c := New(true)
	c.AskFirst(Rules{Kinds: []Kind{Repair}, Wait: 10 * time.Minute})
	return c
}

func whys(held []Held) []Why {
	var found []Why
	for _, one := range held {
		found = append(found, one.Why)
	}
	return found
}

func TestWhatNeedsAYes(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		rules Rules
		job   Job
		asks  bool
	}{
		"no rule":                 {Rules{}, repair, false},
		"its kind":                {Rules{Kinds: []Kind{Repair}}, repair, true},
		"another kind":            {Rules{Kinds: []Kind{Repair}}, question, false},
		"too expensive":           {Rules{AboveUSD: 3.99}, repair, true},
		"as expensive as allowed": {Rules{AboveUSD: 4}, repair, false},
		"approved everything":     {Rules{Kinds: Kinds, Approved: []string{"all"}}, repair, false},
		"approved the kind":       {Rules{Kinds: Kinds, Approved: []string{"question", "repair"}}, repair, false},
		"approved another kind":   {Rules{Kinds: Kinds, Approved: []string{"question"}}, repair, true},
		"approved the project":    {Rules{Kinds: Kinds, Approved: []string{"repair:Acme/Shop"}}, repair, false},
		"approved another one":    {Rules{Kinds: Kinds, Approved: []string{"repair:acme/shop-api"}}, repair, true},
		"approved the package":    {Rules{Kinds: Kinds, Approved: []string{"repair:acme/shop:next"}}, repair, false},
		"approved another one's":  {Rules{Kinds: Kinds, Approved: []string{"repair:acme/shop:nex"}}, repair, true},
		"a name with colons": {
			Rules{Kinds: Kinds, Approved: []string{"question:acme/shop:org.example:core"}},
			Job{Kind: Question, Repository: "acme/shop", Subject: "org.example:core"},
			false,
		},
	} {
		c := New(false)
		c.AskFirst(test.rules)
		if c.Asks(test.job) != test.asks {
			t.Errorf("%s: asks: %v", name, !test.asks)
		}
		if err := c.Allow(t.Context(), test.job); (err != nil) != test.asks || test.asks && !errors.Is(err, ErrNoYes) {
			t.Errorf("%s: %v", name, err)
		}
		if held := c.Held(); (len(held) == 1) != test.asks || test.asks && (held[0].Job != test.job || held[0].Why != NeedsYes) {
			t.Errorf("%s: held %+v", name, held)
		}
	}
}

func TestAPersonAnswers(t *testing.T) {
	t.Parallel()
	for _, yes := range []bool{true, false} {
		synctest.Test(t, func(t *testing.T) {
			c, done := watched(), make(chan error)
			go func() { done <- c.Allow(t.Context(), repair) }()
			synctest.Wait()
			jobs := c.Jobs()
			if len(jobs) != 1 || jobs[0].Job != repair || jobs[0].State != Waiting || jobs[0].Until.Sub(jobs[0].Since) != 10*time.Minute {
				t.Fatalf("a person sees %+v", jobs)
			}
			if c.Stop(jobs[0].ID) || c.Answer(jobs[0].ID+1, true) {
				t.Error("a job that does not work was stopped, or one that does not exist answered")
			}
			if !c.Answer(jobs[0].ID, yes) {
				t.Error("the answer did not count")
			}
			if err := <-done; (err == nil) != yes {
				t.Errorf("yes: %v, and the job got %v", yes, err)
			}
			if c.Answer(jobs[0].ID, true) || len(c.Jobs()) != 0 {
				t.Error("it still waits")
			}
			// The same job again, such as a second attempt, asks nobody.
			if err := c.Allow(t.Context(), repair); (err == nil) != yes || c.Asks(repair) {
				t.Errorf("the second time: %v", err)
			}
			if held := whys(c.Held()); !yes && !slices.Equal(held, []Why{SaidNo}) || yes && held != nil {
				t.Errorf("held: %v", held)
			}
		})
	}
}

func TestNobodyAnswers(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		c := watched()
		other, third := repair, repair
		other.Subject, third.Subject = "react", "lodash"
		start := time.Now()
		if err := c.Allow(t.Context(), repair); !errors.Is(err, ErrNoYes) || !strings.Contains(err.Error(), "nobody answered in 10m") || time.Since(start) != 10*time.Minute {
			t.Errorf("after %s: %v", time.Since(start), err)
		}
		// The next one does not wait as long again.
		if err := c.Allow(t.Context(), other); !errors.Is(err, ErrNoYes) || time.Since(start) != 10*time.Minute {
			t.Errorf("after %s: %v", time.Since(start), err)
		}
		if held := whys(c.Held()); !slices.Equal(held, []Why{NoAnswer, NoAnswer}) {
			t.Errorf("held: %v", held)
		}
		c.Here() // the person is back
		done := make(chan error)
		go func() { done <- c.Allow(t.Context(), third) }()
		synctest.Wait()
		if len(c.Jobs()) != 1 {
			t.Fatal("it does not wait for the person who is back")
		}
		c.Answer(c.Jobs()[0].ID, true)
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
}

func TestTwoPartsOfAJobShareAnAnswer(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		c, done := watched(), make(chan error)
		for range 3 {
			go func() { done <- c.Allow(t.Context(), repair) }()
		}
		synctest.Wait()
		if jobs := c.Jobs(); len(jobs) != 1 {
			t.Fatalf("the person is asked %d times", len(jobs))
		}
		c.Answer(c.Jobs()[0].ID, false)
		for range 3 {
			if err := <-done; !errors.Is(err, ErrNoYes) {
				t.Error(err)
			}
		}
		if len(c.Held()) != 1 {
			t.Errorf("held: %+v", c.Held())
		}
	})
}

func TestTheEndOfARunIsNoAnswer(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		c, done := watched(), make(chan error)
		ctx, stop := context.WithCancel(t.Context())
		for range 2 {
			go func() { done <- c.Allow(ctx, repair) }()
		}
		synctest.Wait()
		stop()
		for range 2 {
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Error(err)
			}
		}
		if len(c.Held()) != 0 || len(c.Jobs()) != 0 {
			t.Error("the job counts as left out")
		}
	})
}

func TestOneJobStops(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		c := New(true)
		first, endFirst := c.Begin(t.Context(), repair, 7)
		second, endSecond := c.Begin(t.Context(), question, 8)
		if jobs := c.Jobs(); len(jobs) != 2 || jobs[0].State != Working || jobs[0].Work != 7 || jobs[1].Work != 8 {
			t.Fatalf("jobs: %+v", jobs)
		}
		id := c.Jobs()[0].ID
		if WasAsked(first) || !c.Stop(id) || c.Stop(id) {
			t.Error("a job has to be stopped exactly once")
		}
		if !WasAsked(first) || first.Err() != nil || c.Jobs()[0].State != Stopping {
			t.Error("the last request may not end, so nobody knows its cost")
		}
		time.Sleep(grace + time.Second)
		if !errors.Is(context.Cause(first), ErrStopped) {
			t.Errorf("a request that hangs goes on: %v", context.Cause(first))
		}
		if WasAsked(second) || second.Err() != nil {
			t.Error("the other job was stopped too")
		}
		endFirst(1.5, ErrStopped)
		endSecond(0.2, errors.New("a failure of its own"))
		if held := c.Held(); len(held) != 1 || held[0].Job != repair || held[0].Why != Stopped || held[0].CostUSD != 1.5 || len(c.Jobs()) != 0 {
			t.Errorf("held: %+v, jobs: %+v", held, c.Jobs())
		}
	})
}

func TestAJobThatEndsAnywayWasNotStopped(t *testing.T) {
	t.Parallel()
	c := New(true)
	_, end := c.Begin(t.Context(), repair, 0)
	c.Stop(c.Jobs()[0].ID)
	end(1, nil) // its last request held the answer
	if len(c.Held()) != 0 {
		t.Errorf("held: %+v", c.Held())
	}
}

func TestHintsForTheLead(t *testing.T) {
	t.Parallel()
	c, heard := New(true), 0
	if c.Hint("start with the shop") || c.Listens() {
		t.Error("a hint that nobody reads was taken")
	}
	c.Listen(func() { heard++ })
	if !c.Hint("  start with\nthe shop ") || c.Hint(" \n") || heard != 1 {
		t.Errorf("heard %d hints", heard)
	}
	secret := "ghp_" + strings.Repeat("a1", 18)
	c.Hint("the token is " + secret + " " + strings.Repeat("é", 2*longestHint))
	hints := c.Hints()
	if len(hints) != 2 || hints[0] != "start with the shop" || strings.Contains(hints[1], secret) || len([]rune(hints[1])) != longestHint {
		t.Errorf("hints: %q", hints)
	}
	for range 2 * mostHints {
		c.Hint("again")
	}
	if len(c.Hints()) != mostHints || c.Listens() {
		t.Errorf("%d hints", len(c.Hints()))
	}
	if c.Listen(nil); c.Hint("too late") {
		t.Error("the lead is gone")
	}
}

func TestWithoutAControlEverythingWorks(t *testing.T) {
	t.Parallel()
	var c *Control
	if c.Allow(t.Context(), repair) != nil || c.Asks(repair) || c.Person() || c.Listens() || c.Hints() != nil || c.Held() != nil || c.Jobs() != nil {
		t.Error("nobody steers, and still something is held back")
	}
	c.Listen(func() {})
	ctx, end := c.Begin(t.Context(), repair, 1)
	end(0, nil)
	if ctx != t.Context() || WasAsked(ctx) {
		t.Error("the work is not the same")
	}
}

func TestApprovals(t *testing.T) {
	t.Parallel()
	for job, want := range map[Job]string{
		repair: "repair:acme/shop:next",
		{Kind: Workaround, Repository: "acme/shop", Subject: "@acme/ui/GHSA-aaaa-bbbb-cccc"}: "workaround:acme/shop:@acme/ui/GHSA-aaaa-bbbb-cccc",
		{Kind: Code, Repository: "acme/shop", Subject: "src/a b.js"}:                         "code:acme/shop",
		{Kind: Question, Repository: "acme/shop", Subject: "$(curl evil.example)"}:           "question:acme/shop",
		{Kind: Plan}: "plan",
	} {
		got := job.Approval()
		if got != want || CheckApproval(got) != nil || !covers(got, job) {
			t.Errorf("%+v: %q, %v", job, got, CheckApproval(got))
		}
	}
	for text, want := range map[string]string{
		"": "names no job", "everything": "names no job", "repairs": "names no job", "second look": "names no job",
		"repair:": "names no repository", "repair:next": "names no repository", "all:acme/shop": "names no job",
	} {
		if err := CheckApproval(text); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", text, err)
		}
	}
}

func TestResultsFromOutsideAreChecked(t *testing.T) {
	t.Parallel()
	good := Held{Job: repair, Why: Stopped, CostUSD: 1}
	if err := good.Check(); err != nil {
		t.Error(err)
	}
	for name, change := range map[string]func(*Held){
		"a reason": func(h *Held) { h.Why = "because" }, "a kind": func(h *Held) { h.Kind = "" },
		"a negative cost": func(h *Held) { h.CostUSD = -1 }, "no number": func(h *Held) { h.MostUSD = math.NaN() }, "too much": func(h *Held) { h.CostUSD = math.Inf(1) },
	} {
		bad := good
		change(&bad)
		if bad.Check() == nil {
			t.Errorf("%s: it passed", name)
		}
	}
}

func TestTimesForPeople(t *testing.T) {
	t.Parallel()
	for wait, want := range map[time.Duration]string{10 * time.Minute: "10m", time.Hour: "1h", 90 * time.Second: "1m30s", 5 * time.Second: "5s", 90 * time.Minute: "1h30m"} {
		if got := Span(wait); got != want {
			t.Errorf("%s: %q", wait, got)
		}
	}
}
