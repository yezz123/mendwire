package triage

import "sync"

const (
	// questionBudget is the most that a question may cost, in dollars, with all
	// its attempts.
	questionBudget = 1.0
	// LeastBudget is what a question usually needs, in dollars. With less, it
	// would only cost money and end without an answer.
	LeastBudget = 0.3
)

// Budget is what all questions of a run may cost together. The agent notices its
// limit only after a step, so a run can cost a few cents more.
type Budget struct {
	limit float64

	mu       sync.Mutex
	returned *sync.Cond
	left     float64
	running  int
}

// NewBudget returns a budget in dollars.
func NewBudget(dollars float64) *Budget {
	budget := &Budget{limit: dollars, left: dollars}
	budget.returned = sync.NewCond(&budget.mu)
	return budget
}

// most is what a question gets when no other one has spent anything.
func (b *Budget) most() float64 { return min(questionBudget, b.limit) }

// take reserves money for one question, or returns 0 when too little is left.
// While other questions run, it waits for what they do not spend.
func (b *Budget) take() float64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	for b.left < questionBudget && b.running > 0 {
		b.returned.Wait()
	}
	amount := min(questionBudget, b.left)
	if amount < LeastBudget {
		return 0
	}
	b.left -= amount
	b.running++
	return amount
}

// settle ends a question and gives back what it did not spend.
func (b *Budget) settle(reserved, spent float64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.left += reserved - spent
	b.running--
	b.returned.Broadcast()
}
