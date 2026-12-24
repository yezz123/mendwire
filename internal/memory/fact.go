// Package memory keeps what teams of agents learned about a repository, for
// later runs. It knows the form and the limits of a fact, and has one file for
// each repository. Whether the line behind a fact is in the project is not
// checked here: that needs the agents' own view of the project.
package memory

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/yezz123/mendwire/internal/redact"
)

const (
	// MaxNew is how many facts one job can add.
	MaxNew = 5
	// MaxPush is how many facts about one repository a run can add to a database.
	MaxPush = 20
	// MaxFacts is how many facts the memory keeps about one repository.
	MaxFacts = 200
	// MaxDays is how long a fact lives, so that a wrong one ends by itself.
	MaxDays = 90
	// MaxText is the length of a text, of a quote and of a file's name, in
	// characters.
	MaxText = 300

	minQuote = 3 // characters; less is in every file
	maxAge   = MaxDays * 24 * time.Hour
)

// Kind says what a fact is about, which decides who gets it.
type Kind string

// The kinds of facts.
const (
	Entry Kind = "entry" // where data from outside comes in
	Data  Kind = "data"  // which data is sensitive, and where it goes
	Style Kind = "style" // how the code is written
	Test  Kind = "test"  // how the tests run
)

// Fact is something that an agent learned about a repository, with the line of
// code that shows it. It can be wrong, so it never counts as a proof.
type Fact struct {
	Kind Kind   `json:"kind"`
	Text string `json:"text"`
	File string `json:"file"`
	Line int    `json:"line"`
	// Quote is the line, or a part of it, as an agent states it. It is never
	// written anywhere: it could hold a password that nobody has found yet, and
	// would outlive the day on which somebody closes the file.
	Quote string `json:"-"`
	// Proof stands for the whole line, once Mendwire has found it. See ProofOf.
	Proof string `json:"proof"`
	// Learned is the day on which an agent stated the fact, such as 2026-12-24.
	Learned string `json:"learned"`
}

// proofForm is what ProofOf returns.
var proofForm = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ProofOf returns what the memory keeps in place of a line of a file. It is the
// same however the line is indented, and another one after any other change.
func ProofOf(file, line string) string {
	sum := sha256.Sum256([]byte(file + "\n" + tidy(line)))
	return hex.EncodeToString(sum[:])
}

// Clean returns the fact in the form that is kept, or says what is wrong with
// it. A later run reads it, so it must be short and hold no keys. A fact needs a
// quote until it has a proof.
func (f Fact) Clean() (Fact, error) {
	f.Text = redact.Text(tidy(f.Text))
	switch {
	case !slices.Contains([]Kind{Entry, Data, Style, Test}, f.Kind):
		return Fact{}, errors.New("the kind has to be entry, data, style or test")
	case f.Text == "":
		return Fact{}, errors.New("the text is empty")
	case tooLong(f.Text):
		return Fact{}, fmt.Errorf("the text is longer than %d characters", MaxText)
	case strings.ContainsFunc(f.Text, unicode.IsControl): // a database refuses some of them
		return Fact{}, errors.New("the text holds a control character")
	case tooLong(f.File):
		return Fact{}, fmt.Errorf("the file's name is longer than %d characters", MaxText)
	case redact.Text(f.File) != f.File:
		return Fact{}, errors.New("the file's name holds a key")
	case strings.ContainsFunc(f.File, unicode.IsControl):
		return Fact{}, errors.New("the file's name holds a control character")
	}
	if f.Proof != "" {
		switch {
		case !proofForm.MatchString(f.Proof):
			return Fact{}, errors.New("the proof has the wrong form")
		case f.Line < 0 || f.Line > math.MaxInt32: // other programs round a larger one
			return Fact{}, errors.New("the line has no possible number")
		}
		f.Quote = ""
		return f, nil
	}
	quote := tidy(f.Quote)
	switch {
	case strings.ContainsAny(strings.TrimSpace(f.Quote), "\r\n"):
		return Fact{}, errors.New("the quote has to be from one line")
	case redact.Text(quote) != quote:
		return Fact{}, errors.New("the quote holds a key; quote another line")
	case utf8.RuneCountInString(quote) < minQuote:
		return Fact{}, errors.New("the quote is too short to show anything")
	case tooLong(quote):
		return Fact{}, fmt.Errorf("the quote is longer than %d characters", MaxText)
	}
	f.Quote = quote
	return f, nil
}

func tooLong(text string) bool { return utf8.RuneCountInString(text) > MaxText }

// tidy makes one line of a text, with one space between two words.
func tidy(text string) string {
	return strings.Join(strings.Fields(strings.ToValidUTF8(text, "?")), " ")
}

// lives reports whether a fact is not too old. The clocks of two computers can
// be a day apart, but a fact from further ahead would never end, so it does not
// count.
func (f Fact) lives(now time.Time) bool {
	learned, err := time.Parse(time.DateOnly, f.Learned)
	age := now.Sub(learned)
	return err == nil && age >= -24*time.Hour && age < maxAge
}

// Add returns the facts with one more at the end. It takes the place of a fact
// of the same kind that says the same.
func Add(facts []Fact, fact Fact) []Fact {
	others := slices.DeleteFunc(slices.Clone(facts), func(other Fact) bool {
		return other.Kind == fact.Kind && strings.EqualFold(other.Text, fact.Text)
	})
	return append(others, fact)
}
