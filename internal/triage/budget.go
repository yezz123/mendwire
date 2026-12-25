package triage

import (
	"fmt"
	"math"
	"sync"

	"github.com/yezz123/mendwire/internal/spend"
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

// LimitQuestion sets the most that one question may cost, in dollars. It comes
// before the first question. A limit with which nothing would be asked is an error.
func (b *Budget) LimitQuestion(dollars float64) error {
	if dollars < LeastBudget || math.IsNaN(dollars) {
		return fmt.Errorf("triage.max_question_usd is $%.2f, and that is too low: a question needs at least $%.2f", dollars, LeastBudget)
	}
	b.question = dollars
	return nil
}

// most is what a question gets when no other one has spent anything.
func (b *Budget) most() float64 { return min(b.question, b.limit) }

// take reserves money for one question, or returns 0 when too little is left.
// While other questions run, it waits for what they do not spend. An urgent
// question can use the part of the month's money that is kept for this.
func (b *Budget) take(urgent bool) float64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	for {
		amount, least := b.question, b.question
		if b.running == 0 { // nobody gives anything back any more
			amount, least = min(b.question, b.left), LeastBudget
		}
		if amount <= b.left && amount >= least {
			if amount = b.Purse.Take(amount, least, urgent); amount > 0 {
				b.left -= amount
				b.running++
				return amount
			}
			if b.running == 0 {
				b.Purse.Refuse()
			}
		}
		if b.running == 0 {
			return 0
		}
		b.returned.Wait()
	}
}

// settle ends a question and gives back what it did not spend.
func (b *Budget) settle(reserved, spent float64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.Purse.Return(reserved - spent)
	b.left += reserved - spent
	b.running--
	b.returned.Broadcast()
}
