package spend

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
)

// Allowance is the part of the month's money that one command may spend. It goes
// from one job of a workflow to the next as a text.
type Allowance struct {
	// ID names what was set aside, for the job that later says what it cost. It is
	// empty when nothing was.
	ID string
	// USD is all that the command may spend, and Usual the part of it that is not
	// only for urgent vulnerabilities.
	USD, Usual float64
	// Spent is what was spent or set aside in the month before that.
	Spent float64
	// Unlimited says that the month has no limit.
	Unlimited bool
	// Missing says that nobody could tell how much is left.
	Missing bool
	// Try counts how often GitHub has started the workflow that set this aside. A
	// job can run again alone, and then an earlier try has spent the money already.
	Try int
	// Used says that this is such a try.
	Used bool
}

// In returns the allowance for a command in the given try of a workflow.
func (a Allowance) In(try int) Allowance {
	if a.ID != "" && a.Try != try {
		a.USD, a.Usual, a.Used = 0, 0, true
	}
	return a
}

// Empty says why there is no money in the allowance, or "" when there is some.
func (a Allowance) Empty() string {
	switch {
	case a.Unlimited:
		return ""
	case a.Missing:
		return "nobody has set aside a part of this month's money for this run, which the command \"mendwire costs reserve\" does"
	case a.Used:
		return "this job ran again, and an earlier try had its part of this month's money. Run the whole workflow again instead"
	case a.USD == 0:
		return "the money for AI of this month is used up, or other runs have set it aside"
	}
	return ""
}

// The texts for an allowance without an amount.
const (
	unlimited = "unlimited"
	missing   = "missing"
	nothing   = "none" // in place of the ID
)

var idPattern = regexp.MustCompile(`^[a-z0-9]{10}$`)

// NewID names something that is set aside.
func NewID() string { return strings.ToLower(rand.Text()[:10]) }

// ValidID reports whether a text can be such a name.
func ValidID(id string) bool { return idPattern.MatchString(id) }

// String returns the text that ParseAllowance reads.
func (a Allowance) String() string {
	switch {
	case a.Unlimited:
		return unlimited
	case a.Missing:
		return missing
	}
	id := a.ID
	if id == "" {
		id = nothing
	}
	return fmt.Sprintf("%s:%.4f:%.4f:%.4f:%d", id, a.USD, a.Usual, a.Spent, a.Try)
}

// ParseAllowance reads what `mendwire costs reserve` prints.
func ParseAllowance(text string) (Allowance, error) {
	switch text {
	case unlimited:
		return Allowance{Unlimited: true}, nil
	case missing:
		return Allowance{Missing: true}, nil
	}
	refused := errors.New("--allowance must be what `mendwire costs reserve` prints")
	parts := strings.Split(text, ":")
	if len(parts) != 5 || parts[0] != nothing && !ValidID(parts[0]) {
		return Allowance{}, refused
	}
	try, err := strconv.Atoi(parts[4])
	if err != nil || try < 0 {
		return Allowance{}, refused
	}
	var amounts [3]float64
	for i, part := range parts[1:4] {
		amount, err := strconv.ParseFloat(part, 64)
		if err != nil || !(amount >= 0 && amount <= math.MaxInt32) || i < 2 && !Amount(amount) {
			return Allowance{}, refused
		}
		amounts[i] = amount
	}
	allowance := Allowance{ID: parts[0], USD: amounts[0], Usual: amounts[1], Spent: amounts[2], Try: try}
	if allowance.Usual > allowance.USD {
		return Allowance{}, refused
	}
	if allowance.ID == nothing {
		allowance.ID, allowance.USD, allowance.Usual = "", 0, 0
	}
	return allowance, nil
}
