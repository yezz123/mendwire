// Package plan holds the plan of a whole run: which jobs there are, in which order
// a lead agent wants them, and what came of them.
//
// Mendwire offers the jobs, and the lead can only choose among them. It cannot
// raise a limit, and what attackers already use is done before anybody asks it.
package plan

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/redact"
	"github.com/yezz123/mendwire/internal/report"
)

// Kind is what a job does.
type Kind string

// The kinds, in the order in which one repository needs them. The answers decide
// what is updated, and a workaround is for what no update resolves.
const (
	Questions   Kind = "questions"   // find out which vulnerabilities affect the project
	Code        Kind = "code"        // judge the mistakes in the project's own code
	Access      Kind = "access"      // look for missing access checks
	Updates     Kind = "updates"     // make and test updates, and let the agent repair them
	Workarounds Kind = "workarounds" // write temporary changes for what has no update
	Repairs     Kind = "repairs"     // repair the mistakes in the project's own code that are real
)

var kinds = []Kind{Questions, Code, Access, Updates, Workarounds, Repairs}

// Changes reports whether a job of this kind changes a project. The others only
// find something out.
func (k Kind) Changes() bool { return !slices.Contains(kinds[:changing], k) }

// changing is where the kinds begin that change a project.
const changing = 3

// Stage says when a kind has its turn in a repository. Lower ones come first.
func (k Kind) Stage() int { return max(changing-1, slices.Index(kinds, k)) }

// Part says which findings a job is about. An empty one means all that are left.
type Part string

// The parts, the most urgent first.
const (
	Attacked Part = "attacked" // packages with a vulnerability that attackers use
	Serious  Part = "serious"  // rated high or critical, or not rated yet
	Rest     Part = "rest"
)

// Job names one job of a run.
type Job struct {
	Repository string `json:"repository"`
	Kind       Kind   `json:"kind"`
	Part       Part   `json:"part,omitempty"`
}

func (j Job) check() error {
	if !config.ValidRepository(j.Repository) || !slices.Contains(kinds, j.Kind) || !slices.Contains([]Part{"", Attacked, Serious, Rest}, j.Part) {
		return fmt.Errorf("the plan has the unknown job %q", []string{j.Repository, string(j.Kind), string(j.Part)})
	}
	return nil
}

// Offer is what the lead gets to see. It holds no text from a project's files.
type Offer struct {
	// MoneyUSD is what all jobs of the kinds questions and code can still cost
	// together.
	MoneyUSD float64
	// AccessUSD is the same for the jobs of the kind access, which have a limit of
	// their own. It is nil without such a job.
	AccessUSD *float64 `json:",omitempty"`
	// MonthUSD is what all jobs can still cost together, also those that repair
	// something. It is nil when the month has no limit.
	MonthUSD *float64 `json:",omitempty"`
	// AtOnce is how many jobs can run at the same time.
	AtOnce int
	// Organization holds facts that people wrote down about all projects.
	Organization string `json:",omitempty"`
	Projects     []Project
	Jobs         []Offered
	// Done says what came of the jobs that have ended.
	Done []Done `json:",omitempty"`
	// PersonSays is what the person who watches the run wrote to the lead.
	PersonSays []string `json:",omitempty"`
}

// Project is one repository with jobs.
type Project struct {
	Name string
	// Notes are facts that the project's team wrote down.
	Notes string `json:",omitempty"`
	// Public says whether a part of it is known to be open to everybody.
	Public bool `json:",omitempty"`
}

// Offered is a job that the lead can choose.
type Offered struct {
	// Number stands for the job in the plan.
	Number     int
	Repository string
	Kind       Kind
	Part       Part `json:",omitempty"`
	// Waiting is how many vulnerabilities, places or updates the job is about. For the
	// kind access it is 1, because nobody knows the number before.
	Waiting int
	// EachUSD is the most that one question or one repair may cost, and MostUSD the
	// most that the whole job may.
	EachUSD, MostUSD float64
	// Findings are the most urgent of what the job is about.
	Findings []Finding `json:",omitempty"`
	// LeftOut says that the last plan left the job out.
	LeftOut bool `json:",omitempty"`
}

// Finding is one thing that a job is about.
type Finding struct {
	ID              string
	Package         string `json:",omitempty"`
	Rating          string
	Affects         string  `json:",omitempty"` // the answer, if there is one
	ChanceOfAttacks float64 `json:",omitempty"` // in the next 30 days, from 0 to 1
	HasUpdate       bool    `json:",omitempty"`
}

// Done is a job that has ended.
type Done struct {
	Repository string
	Kind       Kind
	Part       Part `json:",omitempty"`
	Result     string
	CostUSD    float64
}

// Reply is what the lead answers.
type Reply struct {
	// Why explains the plan as a whole.
	Why     string   `json:"why"`
	Jobs    []Choice `json:"jobs"`
	LeftOut []Choice `json:"left_out"`

	// Model is who answered, and Notes says which models could not be used before
	// that. Neither comes from the model.
	Model string   `json:"-"`
	Notes []string `json:"-"`
}

// Choice is what the lead wants to do with one job.
type Choice struct {
	Number int     `json:"job"`
	USD    float64 `json:"usd"`
	Why    string  `json:"why"`
	// LookAgain asks for a new look at the plan when the job has ended.
	LookAgain bool `json:"look_again"`
}

const (
	maxWhy  = 300  // characters of a reason
	maxText = 1000 // characters of any text in a record
)

// MaxSteps is how many steps the record of a run can hold.
const MaxSteps = 5000

// Check refuses a reply that names a job that nobody offered, or one job twice.
// It leaves money that nobody can count as nothing, and shortens what is too long.
func (r *Reply) Check(offer Offer) error {
	r.Why = tidy(r.Why)
	seen := map[int]bool{}
	check := func(choice *Choice) error {
		known := slices.ContainsFunc(offer.Jobs, func(job Offered) bool { return job.Number == choice.Number })
		switch {
		case !known:
			return fmt.Errorf("there is no job %d", choice.Number)
		case seen[choice.Number]:
			return fmt.Errorf("job %d is in the plan twice", choice.Number)
		}
		seen[choice.Number] = true
		choice.Why = tidy(choice.Why)
		if !(choice.USD > 0) || math.IsInf(choice.USD, 0) { // also what is not a number
			choice.USD = 0
		}
		return nil
	}
	for i := range r.Jobs {
		if err := check(&r.Jobs[i]); err != nil {
			return err
		}
	}
	for i := range r.LeftOut {
		if err := check(&r.LeftOut[i]); err != nil {
			return err
		}
		if r.LeftOut[i].Why == "" {
			return fmt.Errorf("say why job %d is left out", r.LeftOut[i].Number)
		}
	}
	if len(seen) == 0 {
		return errors.New("the plan has no jobs")
	}
	return nil
}

// tidy makes one line of a text by a model, without anything that looks like a key.
func tidy(text string) string { return Line(text, maxWhy) }

// Line makes one short line of a text from outside, and hides keys in it.
func Line(text string, limit int) string {
	return report.Shorten(redact.Text(strings.Join(strings.Fields(text), " ")), limit)
}
