package triage

import (
	"context"
	"fmt"
	"math"
	"sync"

	"github.com/yezz123/mendwire/internal/spend"
	"github.com/yezz123/mendwire/internal/steer"
)

const (
	// questionBudget is the most that a question may cost, in dollars, with all
	// its attempts, unless somebody set another limit.
	questionBudget = 1.0
	// LeastBudget is what a question usually needs, in dollars. With less, it
	// would only cost money and end without an answer.
	LeastBudget = 0.3
)

// Budget is what all questions of a run may cost together. The agent notices its
// limit only after a step, so a run can cost a few cents more.
type Budget struct {
	// Purse holds the money of the month, which other jobs can share. It may be nil.
	Purse *spend.Purse

	limit    float64
	question float64 // the most that one question may cost
	// whole is the budget that this one is a share of. It is nil for the budget of
	// a run.
	whole *Budget

	mu       sync.Mutex
	returned *sync.Cond
	left     float64
	running  int
}

// NewBudget returns a budget in dollars.
func NewBudget(dollars float64) *Budget {
	budget := &Budget{limit: dollars, question: questionBudget, left: dollars}
	budget.returned = sync.NewCond(&budget.mu)
	return budget
}

// Share returns a budget for a part of the questions. What they cost also counts
// for the whole budget, and they stop when either of the two has nothing left. It
// sets no money aside.
func (b *Budget) Share(dollars float64) *Budget {
	share := NewBudget(dollars)
	share.question, share.whole = b.question, b
	return share
}

// LimitQuestion sets the most that one question may cost, in dollars. It comes
// before the first question. A limit with which nothing would be asked is an error.
func (b *Budget) LimitQuestion(dollars float64) error {
	if dollars < LeastBudget || math.IsNaN(dollars) {
		return fmt.Errorf("triage.max_question_usd is $%.2f, and that is too low: a question needs at least $%.2f", dollars, LeastBudget)
	}
	b.question = dollars
	return nil
}

// Left returns the dollars that nobody has spent or reserved. What the month keeps
// for urgent vulnerabilities does not count.
func (b *Budget) Left() float64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return max(0, min(b.left, b.Purse.Left()))
}

// Spend lets work that is no question use up to so many dollars, and counts what
// it cost. It waits for no question, and returns false when less than the least is
// left now.
func (b *Budget) Spend(least, most float64, work func(dollars float64) (cost float64)) bool {
	amount := b.reserve(most, least, false, false)
	if amount == 0 {
		return false
	}
	cost := amount // also when the work crashes
	defer func() { b.settle(amount, cost) }()
	cost = work(amount)
	return true
}

// Most is what a question gets when no other one has spent anything. A share does
// not count here: a question that did not finish with less can get more in a later
// run.
func (b *Budget) Most() float64 {
	if b.whole != nil {
		return b.whole.Most()
	}
	return min(b.question, b.limit)
}

// take reserves money for one question, or returns 0 when too little is left.
// While other questions run, it waits for what they do not spend. An urgent
// question can use the part of the month's money that is kept for this.
func (b *Budget) take(urgent bool) float64 { return b.reserve(b.question, LeastBudget, urgent, true) }

// queue reserves money for some questions, one after the other. Each one waits until
// those before it have theirs, because the most urgent come first and the money may
// not be enough for all.
type queue struct {
	budget *Budget
	served []chan struct{}
}

func (b *Budget) inTurn(n int) *queue {
	q := &queue{b, make([]chan struct{}, n)}
	for i := range q.served {
		q.served[i] = make(chan struct{})
	}
	return q
}

// take reserves the money for question i, or lets others have their turn. Every
// number has to be used once.
func (q *queue) take(i int, yes, urgent bool) float64 {
	defer close(q.served[i])
	if i > 0 {
		<-q.served[i-1]
	}
	if !yes {
		return 0
	}
	return q.budget.take(urgent)
}

// allowed reserves the money for question i when the job may begin. One that waits
// for the yes of a person lets the others go first, and takes its money afterwards.
func (q *queue) allowed(ctx context.Context, control *steer.Control, job steer.Job, i int, urgent bool) (float64, error) {
	if !control.Asks(job) {
		err := control.Allow(ctx, job)
		return q.take(i, err == nil, urgent), err
	}
	go q.take(i, false, urgent)
	if err := control.Allow(ctx, job); err != nil {
		return 0, err
	}
	return q.budget.take(urgent), nil
}

// reserve takes up to so many dollars, or nothing when less than the least is left.
// To get all of them, it can wait for the work that is running.
func (b *Budget) reserve(dollars, least float64, urgent, wait bool) float64 {
	amount := b.hold(dollars, least, urgent, wait)
	if amount == 0 || b.whole == nil {
		return amount
	}
	got := b.whole.reserve(amount, least, urgent, wait)
	switch {
	case got == 0:
		b.release(amount, 0)
	case got < amount:
		b.mu.Lock()
		b.left += amount - got
		b.mu.Unlock()
	}
	return got
}

// hold is reserve for this budget and its purse alone. A share has no purse, because
// the whole budget has it.
func (b *Budget) hold(dollars, least float64, urgent, wait bool) float64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	for {
		last := !wait || b.running == 0 // nobody gives anything back any more
		amount, enough := min(dollars, b.left), dollars
		if last {
			enough = least
		}
		if amount >= enough {
			if amount = b.Purse.Take(amount, enough, urgent); amount > 0 {
				b.left -= amount
				b.running++
				return amount
			}
			if last {
				b.Purse.Refuse()
			}
		}
		if last {
			return 0
		}
		b.returned.Wait()
	}
}

// settle ends a question and gives back what it did not spend.
func (b *Budget) settle(reserved, spent float64) {
	b.release(reserved, spent)
	if b.whole != nil {
		b.whole.settle(reserved, spent)
	}
}

func (b *Budget) release(reserved, spent float64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.Purse.Return(reserved - spent)
	b.left += reserved - spent
	b.running--
	b.returned.Broadcast()
}
