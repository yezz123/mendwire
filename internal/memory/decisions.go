package memory

import (
	"errors"
	"io/fs"
	"slices"
	"time"
)

// Decide writes down what people decided about a repository, in place of the
// decisions before, and leaves its other facts as they are. Each decision keeps its
// day, so it ends 90 days after it, however often it is read again. The list has to be
// complete, also when it is empty: then the file says that there are none.
func Decide(folder, repository string, decisions []Fact, now time.Time) error {
	for _, decision := range decisions {
		if err := CheckLink(decision.Link, repository); err != nil {
			return err
		}
	}
	return change(folder, repository, now, func(saved *file) {
		saved.Decided = true
		saved.Facts = append(slices.DeleteFunc(saved.Facts, isDecision), usable(decisions, repository, now)...)
	})
}

// Decided returns what people decided about a repository, and whether that is known:
// somebody has asked GitHub, and wrote down all there is. It also counts everything
// else in the file.
func Decided(folder, repository string, now time.Time) (decisions []Fact, known bool, left int, err error) {
	using.Lock()
	defer using.Unlock()
	saved, err := open(folder, repository)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, 0, nil
	}
	if err != nil {
		return nil, false, 0, err
	}
	decisions = slices.DeleteFunc(usable(saved.Facts, repository, now), func(fact Fact) bool { return !isDecision(fact) })
	return decisions, saved.Decided, len(saved.Facts) - len(decisions), nil
}

func isDecision(fact Fact) bool { return fact.Kind == Decision }

// Decisions is what people decided about some repositories.
type Decisions map[string][]Fact

// DecisionsIn reads what people decided about these repositories. A decision has no
// line of code that shows it, so whoever can write into the folder can invent one. A
// program that runs project code calls this before, and never reads one after it. A
// file that cannot be used holds none.
func DecisionsIn(folder string, repositories []string, now time.Time) Decisions {
	all := Decisions{}
	for _, repository := range repositories {
		all[key(repository)], _, _, _ = Decided(folder, repository, now)
	}
	return all
}

// About returns the decisions about one repository.
func (d Decisions) About(repository string) []Fact { return d[key(repository)] }
