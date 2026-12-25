// Package spend knows what a command may spend on models, and what each job of a
// model cost.
//
// The sum of a month is kept in an issue, which the commands that ask a model
// cannot change. So a job before them sets a part of the month's money aside, and
// a job after them says what they really spent.
package spend

import (
	"cmp"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/yezz123/mendwire/internal/llm"
	"github.com/yezz123/mendwire/skills"
)

// Eval is the kind of the jobs in an eval. All other kinds are the names of
// skills.
const Eval = "eval"

// names says what the kinds of jobs are called, for people.
var names = map[string]string{
	skills.Triage: "Triage", skills.SecondLook: "Second look", skills.Judge: "Code", skills.DoubtCode: "Second look at code",
	skills.Repair: "Repair", skills.Workaround: "Workaround", skills.Review: "Review", skills.Plan: "Plan", Eval: "Eval",
	skills.ShowMistake: "Test for a mistake", skills.RepairCode: "Repair of code",
	skills.ListEntries: "List of places", skills.CheckAccess: "Access checks", skills.DoubtAccess: "Second look at access checks",
}

// KindName returns the name of a kind of job for people.
func KindName(kind string) string { return cmp.Or(names[kind], kind) }

// Reads reports whether jobs of a kind answer questions, and change nothing.
func Reads(kind string) bool {
	return skills.Doubts(kind) || slices.Contains([]string{skills.Triage, skills.Judge, skills.ListEntries, skills.CheckAccess}, kind)
}

const (
	// maxUSD and maxTokens are more than one job can take. Without a limit, a few
	// huge numbers from a forged file would make every sum useless.
	maxUSD    = 10_000
	maxTokens = 1 << 40
	maxName   = 300 // characters
)

// Job is one piece of work of a model, and what it cost.
type Job struct {
	Repository string `json:"repository,omitempty"`
	Kind       string `json:"kind"`
	// Subject is the package or the file that it was about.
	Subject string `json:"subject,omitempty"`
	Model   string `json:"model"`
	// USD is what it cost. When nobody knows that, because Mendwire was stopped in
	// the middle, it is all that the job was allowed to cost.
	USD float64 `json:"usd"`
	// Unknown says that the model has no price and its provider named none. Such a
	// job did not cost nothing.
	Unknown bool      `json:"unknown,omitempty"`
	Tokens  llm.Usage `json:"tokens"`
	// Failed says that it ended without a result.
	Failed bool `json:"failed,omitempty"`
	// Helpers says that this is a part of the job before it, and not one more: what
	// helpers of a team did whose model is not the lead's.
	Helpers bool `json:"helpers,omitempty"`
}

// Validate checks a job that another process wrote down.
func (j Job) Validate() error {
	text := func(value string) bool {
		return len(value) <= maxName && !strings.ContainsFunc(value, unicode.IsControl)
	}
	count := func(tokens int) bool { return tokens >= 0 && tokens <= maxTokens }
	switch {
	case names[j.Kind] == "":
		return fmt.Errorf("%q is no kind of job", j.Kind)
	case j.Model == "" || !text(j.Model) || !text(j.Repository) || !text(j.Subject):
		return errors.New("a job has a name that cannot be one")
	case !Amount(j.USD):
		return fmt.Errorf("a job cannot cost $%v", j.USD)
	case !count(j.Tokens.Input) || !count(j.Tokens.Output) || !count(j.Tokens.Cached) || j.Tokens.Cached > j.Tokens.Input:
		return errors.New("a job has a number of tokens that cannot be one")
	}
	return nil
}

// tidy makes a job fit for Validate. Its subject can come from a file of a project,
// and its numbers from a provider.
func (j Job) tidy() Job {
	name := func(text string) string {
		text = strings.Map(func(r rune) rune {
			if unicode.IsControl(r) {
				return -1
			}
			return r
		}, strings.ToValidUTF8(text, ""))
		for len(text) > maxName {
			_, size := utf8.DecodeLastRuneInString(text)
			text = text[:len(text)-size]
		}
		return text
	}
	count := func(tokens int) int { return min(max(0, tokens), maxTokens) }
	j.Repository, j.Subject, j.Model = name(j.Repository), name(j.Subject), cmp.Or(name(j.Model), "unknown")
	j.Tokens = llm.Usage{Input: count(j.Tokens.Input), Cached: min(count(j.Tokens.Cached), count(j.Tokens.Input)), Output: count(j.Tokens.Output)}
	if !Amount(j.USD) {
		j.USD = 0
	}
	j.USD = Round(j.USD)
	return j
}

// Amount reports whether a number can be what a job or a run cost.
func Amount(usd float64) bool { return usd >= 0 && usd <= maxUSD } // not a number is neither

// Sum returns what jobs cost together.
func Sum(jobs []Job) float64 {
	sum := 0.0
	for _, job := range jobs {
		sum += max(0, job.USD)
	}
	return sum
}

// Round cuts off what no provider charges, so that a saved number stays short.
func Round(usd float64) float64 { return math.Round(usd*1e6) / 1e6 }
