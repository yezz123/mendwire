package spend

import (
	"fmt"
	"math"
	"slices"
	"sync"

	"github.com/yezz123/mendwire/internal/llm"
	"github.com/yezz123/mendwire/internal/report"
)

// Purse holds the money that one command may spend, and writes down what each of
// its jobs cost. The limits for a run, a question and a repair hold besides it. A
// nil purse has no limit and writes nothing down.
type Purse struct {
	allowance Allowance

	mu sync.Mutex
	// left is what the command may still spend, and usual the part of it that is not
	// kept for urgent vulnerabilities.
	left, usual float64
	jobs        []Job
	refused     int
	// unpriced is a model that nobody knows the price of. The limit cannot count it.
	unpriced string
}

// NewPurse returns a purse with what was set aside.
func NewPurse(allowance Allowance) *Purse {
	return &Purse{allowance: allowance, left: allowance.USD, usual: allowance.Usual}
}

// Limited reports whether a limit for the month holds.
func (p *Purse) Limited() bool { return p != nil && !p.allowance.Unlimited }

// Take reserves up to most dollars for a job, or returns 0 when there are less
// than least. An urgent job can also use what is kept for those.
func (p *Purse) Take(most, least float64, urgent bool) float64 {
	if !p.Limited() {
		return most
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	amount := min(most, p.available(urgent))
	if amount < least || amount <= 0 {
		return 0
	}
	p.left -= amount
	p.usual -= amount
	return amount
}

// Return gives back what a job reserved and did not spend. It is less than zero
// when the job cost more.
func (p *Purse) Return(usd float64) {
	if !p.Limited() {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.left += usd
	p.usual += usd
}

func (p *Purse) available(urgent bool) float64 {
	switch {
	case p.unpriced != "":
		return 0
	case urgent:
		return p.left
	}
	return min(p.left, p.usual)
}

// Left returns what jobs that are not urgent could get now.
func (p *Purse) Left() float64 {
	if !p.Limited() {
		return math.Inf(1)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return max(0, p.available(false))
}

// Has reports whether a job could get this much now.
func (p *Purse) Has(usd float64, urgent bool) bool {
	if !p.Limited() {
		return true
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.available(urgent) >= usd
}

// Refuse counts a job that did not start, because the purse had too little for it.
func (p *Purse) Refuse() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.refused++
}

// Add writes down a job that has ended, and after it the parts of its helpers. When
// the limit cannot count one of their models, nothing else starts.
func (p *Purse) Add(jobs ...Job) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, job := range jobs {
		p.jobs = append(p.jobs, job.tidy())
		if job.Unknown && !p.allowance.Unlimited {
			p.unpriced = job.Model
		}
	}
}

// Jobs returns what was written down.
func (p *Purse) Jobs() []Job {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.jobs)
}

// Used returns the tokens of all jobs, and whether one of them has no price.
func (p *Purse) Used() (tokens llm.Usage, unknown bool) {
	for _, job := range p.Jobs() {
		tokens.Add(job.Tokens)
		unknown = unknown || job.Unknown
	}
	return tokens, unknown
}

// Nearly is the part of the month's money after which people hear about it. The
// rest is only for urgent vulnerabilities.
const Nearly = 0.8

// Why says why the agent did not do everything. It is empty when that has nothing
// to do with the limit for the month.
func (p *Purse) Why() string {
	if !p.Limited() {
		return ""
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.unpriced != "" {
		return fmt.Sprintf("nobody knows what %s costs, so the limit for the month cannot work, and the agent stopped. "+
			"Add the price of the model under providers in the configuration, or 0 if it is free", p.unpriced)
	}
	if p.refused == 0 {
		return ""
	}
	why := p.allowance.Empty()
	switch {
	case why != "":
	case p.usual < p.left:
		why = "what is left of this month's money for AI is kept for urgent vulnerabilities"
	default:
		why = "this run has used up its part of this month's money for AI"
	}
	return fmt.Sprintf("%s for the agent did not start, because %s", report.Count(p.refused, "job"), why)
}

// Notes says in Markdown what people have to know about the limit for the month
// after this run.
func (p *Purse) Notes(limit float64) []string {
	if !p.Limited() {
		return nil
	}
	var notes []string
	if spent := p.allowance.Spent; spent >= limit*Nearly && !p.allowance.Missing {
		notes = append(notes, fmt.Sprintf("**$%.2f of the $%.2f for AI this month** were spent or set aside before this run.", spent, limit))
	}
	if why := p.Why(); why != "" {
		notes = append(notes, "**The agent did not do everything:** "+report.Escape(why)+". Everything that needs no AI went on.")
	}
	return notes
}

// Need is what a command would like to spend.
type Need struct {
	// Most is what it costs when every job of it uses all that it may, and One is
	// the most that a single job may cost.
	Most, One float64
	// Whole says that a part of the money is no use, as in an eval.
	Whole bool
	// Person says that somebody waits for the answer. Then nothing is kept for
	// urgent vulnerabilities: a person decides what is urgent.
	Person bool
}

// Of returns what a command may spend, when so much of the limit for the month is
// spent or set aside, and the part of it that every job can use. Unless it needs
// the whole amount, a command gets at most half of what is left, so that others
// can work at the same time.
func (n Need) Of(limit, spent float64) (usd, usual float64) {
	left := max(0, limit-spent)
	usual = Round(max(0, limit*Nearly-spent))
	switch {
	case n.Whole:
		if usual < n.Most || n.Most > maxUSD {
			return 0, 0
		}
		return n.Most, n.Most
	case n.Person:
		usual = left
	}
	usd = min(n.Most, maxUSD, max(left/2, min(left, n.One)))
	usd = math.Floor(usd*1e4) / 1e4 // the text of an allowance has four digits, and must not say more
	return usd, min(usd, usual)
}
