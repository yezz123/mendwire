// Package steer lets a person steer the agents of a run while they work: say yes to
// a job before it begins, stop one, and tell the lead something.
//
// Only the program that started the run can do that, and it needs the Control that
// it gave to the run. Nothing here listens on a network or reads a file, so no page
// in a browser and no code of a project can reach it.
package steer

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/yezz123/mendwire/internal/redact"
)

// Kind says what an agent does in a job.
type Kind string

// The kinds of jobs.
const (
	Question   Kind = "question"   // find out which vulnerabilities of a package affect a project
	Code       Kind = "code"       // judge the mistakes in one file
	Access     Kind = "access"     // look for missing access checks in a project
	Repair     Kind = "repair"     // repair an update that breaks something
	Workaround Kind = "workaround" // write a temporary change
	Review     Kind = "review"     // do what people ask for in an open pull request
	Plan       Kind = "plan"       // plan the run
	// RepairCode is to repair a mistake in one file, with a test that shows it.
	RepairCode Kind = "repair-code"

	// SecondLook is a part of a question, so a yes to the question covers it.
	SecondLook Kind = "second look"
)

// Kinds are those that can wait for a yes.
var Kinds = []Kind{Question, Code, Access, Repair, Workaround, RepairCode, Review, Plan}

// Job is one piece of work for an agent.
type Job struct {
	Kind       Kind   `json:"kind"`
	Repository string `json:"repository,omitempty"`
	// Subject is a package, a file, or for a workaround the vulnerability.
	Subject string `json:"subject,omitempty"`
	// MostUSD is the most that the job may cost, with all its attempts.
	MostUSD float64 `json:"most_usd"`
}

// name tells the job from all others of a run.
func (j Job) name() string {
	return strings.Join([]string{string(j.Kind), j.Repository, j.Subject}, ":")
}

var plain = regexp.MustCompile(`^[a-zA-Z0-9._/@:+-]+$`)

// Approval is what a person can write to allow the job in the next run. The subject
// comes from a project. When it could mean something to a shell, only the kind and
// the repository are in it.
func (j Job) Approval() string {
	parts := []string{string(j.Kind)}
	for _, part := range []string{j.Repository, j.Subject} {
		if part == "" || strings.HasPrefix(part, "-") || !plain.MatchString(part) {
			break
		}
		parts = append(parts, part)
	}
	return strings.Join(parts, ":")
}

// Everything is the approval that covers all jobs.
const Everything = "all"

// CheckApproval says what is wrong with something that a person wrote to allow jobs.
func CheckApproval(text string) error {
	kind, rest, more := strings.Cut(text, ":")
	switch {
	case text == Everything:
		return nil
	case !slices.Contains(Kinds, Kind(kind)):
		return fmt.Errorf("%q names no job. Write %q, or one of %s, alone or with a repository: repair:acme/shop", text, Everything, List(Kinds))
	case more && !strings.Contains(rest, "/"):
		return fmt.Errorf("%q names no repository. Write it like repair:acme/shop, or repair:acme/shop:next for one package", text)
	}
	return nil
}

// List writes kinds for people.
func List(kinds []Kind) string {
	names := make([]string, len(kinds))
	for i, kind := range kinds {
		names[i] = string(kind)
	}
	return strings.Join(names, ", ")
}

func covers(approval string, job Job) bool {
	kind, rest, more := strings.Cut(approval, ":")
	if approval == Everything || !more && Kind(kind) == job.Kind {
		return true
	}
	repository, subject, exact := strings.Cut(rest, ":")
	return Kind(kind) == job.Kind && strings.EqualFold(repository, job.Repository) && (!exact || subject == job.Subject)
}

// Rules say which jobs need a yes.
type Rules struct {
	Kinds []Kind
	// AboveUSD also covers every job that may cost more. 0 means that no cost needs
	// a yes.
	AboveUSD float64
	// Wait is how long a job waits for an answer.
	Wait time.Duration
	// Approved is what a person has allowed before the run.
	Approved []string
}

// Why says why a job did not start or did not end.
type Why string

// The reasons.
const (
	NeedsYes Why = "needs a yes" // and nobody was there to ask
	NoAnswer Why = "no answer"
	SaidNo   Why = "no"
	Stopped  Why = "stopped" // while it worked
)

var reasons = []Why{NeedsYes, NoAnswer, SaidNo, Stopped}

// Held is a job that did not do its work because of a person, or without one.
type Held struct {
	Job
	Why     Why     `json:"why"`
	CostUSD float64 `json:"cost_usd,omitempty"`
}

// Check looks at the form of what can come from outside.
func (h Held) Check() error {
	amounts := []float64{h.MostUSD, h.CostUSD}
	switch {
	case !slices.Contains(reasons, h.Why) || !slices.Contains(append(slices.Clone(Kinds), SecondLook), h.Kind):
		return fmt.Errorf("a job has the unknown state %q or %q", h.Kind, h.Why)
	case slices.ContainsFunc(amounts, func(dollars float64) bool { return !(dollars >= 0 && dollars < 1e9) }): // also what is not a number
		return errors.New("a job has a cost that is no amount of money")
	}
	return nil
}

var (
	// ErrStopped is the error of a job that a person stopped.
	ErrStopped = errors.New("a person stopped the agent")
	// ErrNoYes is in the error of a job that did not start.
	ErrNoYes = errors.New("the job needs the yes of a person")
)

// State says how far a job is.
type State string

// The states of a job that is not over.
const (
	Waiting  State = "waiting" // for a yes
	Working  State = "working"
	Stopping State = "stopping"
)

// Seen is a job as a person sees it.
type Seen struct {
	Job
	ID    int
	State State
	Since time.Time
	Until time.Time // for a job that waits: when it is left out
	Work  int       // its number in the journal, or 0
}

const (
	// grace is how long the last request of an agent may take, so that its cost is
	// known, before it is cut off.
	grace = 2 * time.Minute
	// mostHints and longestHint limit what the lead has to read.
	mostHints, longestHint = 10, 500
)

type entry struct {
	Seen
	answer  chan bool     // gets the yes or the no
	over    chan struct{} // closed when the job does not wait any more
	stopped chan struct{} // closed when a person stops it
	cancel  context.CancelCauseFunc
}

// Control connects a run with the person who watches it. A nil Control allows
// everything, and nobody can stop anything.
type Control struct {
	person bool

	mu      sync.Mutex
	rules   Rules
	away    bool // whether nobody answered the last time
	last    int
	open    []*entry
	decided map[string]error // what became of the jobs that needed a yes, by their names
	held    []Held
	hints   []string
	hear    func() // tells the lead about a hint; nil when there is no lead
}

// New returns a Control. Person says whether somebody watches the run and can answer.
func New(person bool) *Control {
	return &Control{person: person, decided: map[string]error{}}
}

// AskFirst sets which jobs need a yes. It comes before the run.
func (c *Control) AskFirst(rules Rules) { c.rules = rules }

// Person reports whether somebody watches the run.
func (c *Control) Person() bool { return c != nil && c.person }

func (c *Control) needsYes(job Job) bool {
	return (slices.Contains(c.rules.Kinds, job.Kind) || c.rules.AboveUSD > 0 && job.MostUSD > c.rules.AboveUSD) &&
		!slices.ContainsFunc(c.rules.Approved, func(approval string) bool { return covers(approval, job) })
}

// Asks reports whether a job would have to wait for a yes.
func (c *Control) Asks(job Job) bool {
	if c == nil || !c.needsYes(job) {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	_, known := c.decided[job.name()]
	return !known
}

// Allow returns nil when a job may begin. If it needs a yes, Allow waits for the
// person. An answer counts for the whole run. Somebody who did not answer once is
// taken to be away, so that the next job does not wait as long again.
func (c *Control) Allow(ctx context.Context, job Job) error {
	if c == nil || !c.needsYes(job) {
		return nil
	}
	c.mu.Lock()
	for {
		if err, known := c.decided[job.name()]; known {
			c.mu.Unlock()
			return err
		}
		same := slices.IndexFunc(c.open, func(other *entry) bool { return other.State == Waiting && other.name() == job.name() })
		if same < 0 {
			break
		}
		over := c.open[same].over
		c.mu.Unlock()
		select {
		case <-over:
		case <-ctx.Done():
			return context.Cause(ctx)
		}
		c.mu.Lock()
	}
	if !c.person || c.away {
		defer c.mu.Unlock()
		if c.person {
			return c.leaveOut(job, NoAnswer, "nobody answered")
		}
		return c.leaveOut(job, NeedsYes, "nobody was there to ask")
	}
	now := time.Now()
	waiting := c.add(Seen{Job: job, State: Waiting, Since: now, Until: now.Add(c.rules.Wait)})
	c.mu.Unlock()

	timer := time.NewTimer(c.rules.Wait)
	defer timer.Stop()
	yes, late := false, false
	select {
	case yes = <-waiting.answer:
	case <-timer.C:
		late = true
	case <-ctx.Done():
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.remove(waiting)
	select { // it may have come just now
	case yes = <-waiting.answer:
		late = false
	default:
	}
	switch {
	case yes:
		c.decided[job.name()] = nil
		return nil
	case ctx.Err() != nil:
		return context.Cause(ctx)
	case late:
		c.away = true
		return c.leaveOut(job, NoAnswer, "nobody answered in "+Span(c.rules.Wait))
	}
	return c.leaveOut(job, SaidNo, "a person said no")
}

// Span writes a time that somebody chose, such as 10m.
func Span(wait time.Duration) string {
	text := wait.String()
	if strings.HasSuffix(text, "m0s") {
		text = strings.TrimSuffix(text, "0s")
	}
	if strings.HasSuffix(text, "h0m") {
		text = strings.TrimSuffix(text, "0m")
	}
	return text
}

func (c *Control) leaveOut(job Job, why Why, words string) error {
	err := fmt.Errorf("%w: %s", ErrNoYes, words)
	c.decided[job.name()] = err
	c.held = append(c.held, Held{Job: job, Why: why})
	return err
}

func (c *Control) add(seen Seen) *entry {
	c.last++
	seen.ID = c.last
	added := &entry{Seen: seen, answer: make(chan bool, 1), over: make(chan struct{}), stopped: make(chan struct{})}
	c.open = append(c.open, added)
	return added
}

func (c *Control) remove(gone *entry) {
	close(gone.over)
	c.open = slices.DeleteFunc(c.open, func(other *entry) bool { return other == gone })
}

type stopKey struct{}

// Begin shows a job that works now. The work gets the context, and end hears what
// it cost and how it ended.
func (c *Control) Begin(ctx context.Context, job Job, work int) (_ context.Context, end func(costUSD float64, err error)) {
	if c == nil {
		return ctx, func(float64, error) {}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	working := c.add(Seen{Job: job, State: Working, Since: time.Now(), Work: work})
	ctx, working.cancel = context.WithCancelCause(ctx)
	ctx = context.WithValue(ctx, stopKey{}, working.stopped)
	return ctx, func(costUSD float64, err error) {
		c.mu.Lock()
		defer c.mu.Unlock()
		working.cancel(nil)
		c.remove(working)
		if err != nil && working.State == Stopping {
			c.held = append(c.held, Held{Job: job, Why: Stopped, CostUSD: costUSD})
		}
	}
}

// Asked returns a channel that is closed when a person wants to stop the job that a
// context belongs to. Whoever finishes its last request before it ends knows what the
// job cost. Later, the context ends too.
func Asked(ctx context.Context) <-chan struct{} {
	stopped, _ := ctx.Value(stopKey{}).(chan struct{})
	return stopped
}

// WasAsked reports whether a person wants to stop the job of a context.
func WasAsked(ctx context.Context) bool {
	select {
	case <-Asked(ctx):
		return true
	default:
		return false
	}
}

// Jobs lists what waits and what works, the longest first.
func (c *Control) Jobs() []Seen {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var seen []Seen
	for _, one := range c.open {
		seen = append(seen, one.Seen)
	}
	slices.SortStableFunc(seen, func(a, b Seen) int { return rank(a) - rank(b) })
	return seen
}

func rank(seen Seen) int {
	if seen.State == Waiting {
		return 0
	}
	return 1
}

func (c *Control) find(id int, state State) *entry {
	c.away = false
	for _, one := range c.open {
		if one.ID == id && one.State == state {
			return one
		}
	}
	return nil
}

// Answer says yes or no to a job that waits. It returns false when the job does not
// wait any more.
func (c *Control) Answer(id int, yes bool) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	found := c.find(id, Waiting)
	if found == nil {
		return false
	}
	select {
	case found.answer <- yes:
		return true
	default: // it has an answer already
		return false
	}
}

// Stop ends a job that works. What it has found so far stays. It returns false when
// the job is over.
func (c *Control) Stop(id int) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	found := c.find(id, Working)
	if found == nil {
		return false
	}
	found.State = Stopping
	close(found.stopped)
	time.AfterFunc(grace, func() { found.cancel(ErrStopped) })
	return true
}

// Here says that the person is back, so that the next job waits for an answer again.
func (c *Control) Here() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.away = false
}

// Listen names the function that hears of a new hint. Without one, nobody would read
// it, so Hint refuses it.
func (c *Control) Listen(hear func()) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.hear = hear
}

// Listens reports whether a lead would read a hint.
func (c *Control) Listens() bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hear != nil && len(c.hints) < mostHints
}

// Hint tells the lead something. It returns false when nobody would read it.
func (c *Control) Hint(text string) bool {
	text = redact.Text(strings.Join(strings.Fields(text), " ")) // the summary shows it
	if letters := []rune(text); len(letters) > longestHint {
		text = string(letters[:longestHint])
	}
	if text == "" || !c.Listens() {
		return false
	}
	c.mu.Lock()
	c.away, c.hints = false, append(c.hints, text)
	hear := c.hear
	c.mu.Unlock()
	hear()
	return true
}

// Hints returns all that the person has told the lead in this run.
func (c *Control) Hints() []string {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.hints)
}

// Held returns the jobs that did not do their work.
func (c *Control) Held() []Held {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.held)
}
