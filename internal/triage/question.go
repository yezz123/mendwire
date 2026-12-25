package triage

import (
	"context"
	"errors"
	"slices"

	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/redact"
	"github.com/yezz123/mendwire/internal/report"
)

const (
	// perQuestion is how many vulnerabilities of one package share a question,
	// so that the agent reads the same code only once.
	perQuestion = 6
	maxDetails  = 6000 // characters of an advisory
	maxEarlier  = 5    // answers about the same package, and decisions of the team
)

// Question asks about vulnerabilities of one package in one project.
type Question struct {
	// Repository keeps what a team remembers about one project apart from the
	// others. It is not a part of what the agent reads.
	Repository string `json:"-"`
	// Models names who is asked: the first one, and the next one when that cannot be
	// used. Without any, the asker decides. The agent does not read this either.
	Models          []string `json:"-"`
	Package         string
	Ecosystem       string
	Uses            []Use
	Vulnerabilities []Vulnerability
	// Notes are facts that the project's team wrote down.
	Notes string `json:",omitempty"`
	// Organization holds facts about all projects, and is used like Notes.
	Organization string `json:",omitempty"`
	// Regions says where the project runs. With them, the agent also answers what
	// an attacker can reach in each.
	Regions []Region `json:",omitempty"`
	// Accepted holds vulnerabilities of the package that the team decided to
	// live with.
	Accepted []Accepted `json:",omitempty"`
	// Earlier holds answers about the same package.
	Earlier []Earlier `json:",omitempty"`
	// Corrections holds what people wrote about answers that were wrong, here or in
	// another project.
	Corrections []Corrected `json:",omitempty"`
	// Report is what a person wrote in an issue, with any logs.
	Report string `json:",omitempty"`
	// Refused says what was wrong with the agent's last answers.
	Refused []string `json:",omitempty"`
}

// Use is one place that declares the package.
type Use struct {
	Version, File string
	Scope         model.Scope `json:",omitempty"`
}

// Vulnerability is what is known about one vulnerability.
type Vulnerability struct {
	ID, Summary, Details string
	OfficialRating       string
	FixedIn              string `json:",omitempty"`
	UsedByAttackers      bool
}

// Earlier is an answer about the same package.
type Earlier struct{ Vulnerability, Answer, Reason string }

// Accepted is a decision of the team.
type Accepted struct{ Vulnerability, Reason string }

// Reply is what the agent answers.
type Reply struct {
	Answers []Answer
	CostUSD float64
	// Model is who answered, or the last one that tried.
	Model string
	// Notes says which models could not be used before that.
	Notes []string
}

// ErrUnfinished says that the agent has no answer, because it used up its money,
// its time or its tries, or because the model refused.
var ErrUnfinished = errors.New("the agent did not finish")

// Asker asks the agent a question about the checkout in dir. It returns the cost
// also when it fails, and ErrUnfinished when more of the same would not help.
type Asker interface {
	Ask(ctx context.Context, dir string, question Question, budgetUSD float64) (Reply, error)
}

// grouped splits the topics to ask about into questions about one package each.
func grouped(topics []*topic) [][]*topic {
	var order []string
	byPackage := map[string][]*topic{}
	for _, item := range topics {
		if item.answer != nil || item.waits != "" || item.later {
			continue
		}
		name := item.finding.Component.Ecosystem + "\x00" + item.finding.Component.Name
		if byPackage[name] == nil {
			order = append(order, name)
		}
		byPackage[name] = append(byPackage[name], item)
	}
	var questions [][]*topic
	for _, name := range order {
		questions = slices.AppendSeq(questions, slices.Chunk(byPackage[name], perQuestion))
	}
	return questions
}

func questionAbout(request Request, open, all []*topic) Question {
	component := open[0].finding.Component
	question := Question{
		Repository: request.Repository, Package: component.Name, Ecosystem: component.Ecosystem,
		Notes: request.Notes, Organization: request.Organization, Regions: request.Regions,
		Accepted: request.acceptedIn(component), Corrections: request.corrected(open), Report: request.Report,
	}
	for _, item := range open {
		question.Vulnerabilities = append(question.Vulnerabilities, describe(item))
		for _, use := range item.uses {
			if !slices.Contains(question.Uses, use) {
				question.Uses = append(question.Uses, use)
			}
		}
	}
	for _, item := range all {
		if item.answer != nil && item.finding.Component.Name == component.Name && item.finding.Component.Ecosystem == component.Ecosystem && len(question.Earlier) < maxEarlier {
			question.Earlier = append(question.Earlier, Earlier{item.finding.Advisory.ID, string(item.answer.Verdict), item.answer.Reason})
		}
	}
	return question
}

// again asks only about what is still open, and says what was wrong.
func (q Question) again(open []*topic) Question {
	q.Refused, q.Vulnerabilities = nil, nil
	for _, item := range open {
		if item.refused != "" {
			q.Refused = append(q.Refused, item.finding.Advisory.ID+": "+item.refused)
		}
		q.Vulnerabilities = append(q.Vulnerabilities, describe(item))
	}
	return q
}

// acceptedIn returns the decisions about a package.
func (r Request) acceptedIn(component model.Component) []Accepted {
	var accepted []Accepted
	for _, ignored := range r.Accepted {
		decision := Accepted{ignored.Advisory.ID, redact.Text(ignored.Reason)}
		if ignored.Component.Name == component.Name && ignored.Component.Ecosystem == component.Ecosystem &&
			!slices.Contains(accepted, decision) && len(accepted) < maxEarlier {
			accepted = append(accepted, decision)
		}
	}
	return accepted
}

func describe(item *topic) Vulnerability {
	advisory := item.finding.Advisory
	return Vulnerability{
		ID: advisory.ID, Summary: advisory.Summary, Details: report.Shorten(item.details, maxDetails), OfficialRating: advisory.Severity.String(),
		FixedIn: item.finding.FixedVersion, UsedByAttackers: Attacked(item.finding),
	}
}
