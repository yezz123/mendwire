package triage

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/redact"
	"github.com/yezz123/mendwire/internal/scan"
)

const (
	// perQuestion is how many vulnerabilities of one package share a question,
	// so that the agent reads the same code only once.
	perQuestion = 6
	// atOnce is how many questions about one project run at the same time.
	atOnce = 3
	// attempts is how often the agent may answer. The second time it sees why
	// Mendwire refused the first answer.
	attempts = 2
	// questionBudget is the most that a question may cost, in dollars, with all
	// its attempts.
	questionBudget = 1.0
	// LeastBudget is what a question usually needs, in dollars. With less, it
	// would only cost money and end without an answer.
	LeastBudget = 0.3

	// MaxAge is how long an answer holds at most.
	MaxAge        = 30 * 24 * time.Hour
	maxAgeNotSure = 7 * 24 * time.Hour
	maxDetails    = 6000
	maxEarlier    = 5

	// onlySummary marks the basis of an answer that had to do without the full
	// text of the advisory, because it could not be loaded.
	onlySummary = "-summary"
)

// Question asks about vulnerabilities of one package in one project.
type Question struct {
	Repository      string
	Package         string
	Ecosystem       string
	Uses            []Use
	Vulnerabilities []Vulnerability
	// Notes are facts that the project's team wrote down.
	Notes string `json:",omitempty"`
	// Accepted holds vulnerabilities of the package that the team decided to
	// live with.
	Accepted []Accepted `json:",omitempty"`
	// Earlier holds answers about the same package.
	Earlier []Earlier `json:",omitempty"`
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
}

// ErrUnfinished says that the agent used up its money, its time or its tries
// without an answer.
var ErrUnfinished = errors.New("the agent did not finish")

// Asker asks the agent a question about the checkout in dir. It returns the cost
// also when it fails, and ErrUnfinished when more of the same would not help.
type Asker interface {
	Ask(ctx context.Context, dir string, question Question, budgetUSD float64) (Reply, error)
}

// Memory keeps answers between runs.
type Memory interface {
	Answer(key string) (Answer, bool)
	SaveAnswer(key string, answer Answer)
}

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

// Triager asks the agent about findings, checks its answers and remembers them.
type Triager struct {
	Asker Asker
	// Model names who answers. The answers of another model are not reused.
	Model  string
	Budget *Budget
	// Details returns the full text of an advisory. It may be nil.
	Details func(ctx context.Context, advisory model.Advisory) (string, error)
	// Memory may be nil.
	Memory Memory
	Now    func() time.Time
}

// Request describes what to look at.
type Request struct {
	Repository string
	Dir        string
	Findings   []model.Finding
	// Notes are facts from the project's team, and Accepted is what they decided
	// to live with. When either changes, the agent looks again.
	Notes    string
	Accepted []scan.Ignored
	// Asked says that a person wants to know about these findings, so the ones
	// in development tools count too.
	Asked bool
	// Report is what a person wrote about these findings. With a report, the
	// agent looks again even when it has answered before.
	Report string
	// Closed lists files with secrets, which the agent must not see. Mendwire
	// still looks up proofs in them.
	Closed []string
}

// Result holds the answers about one project.
type Result struct {
	Answers []Answer `json:"answers,omitempty"`
	CostUSD float64  `json:"cost_usd,omitempty"`
	// Waiting counts vulnerabilities that got no answer in this run.
	Waiting int `json:"waiting,omitempty"`
	// Problems says why, when it is not only the cost limit.
	Problems []string `json:"problems,omitempty"`
}

// topic is one vulnerability in one package, wherever the project declares it.
type topic struct {
	finding  model.Finding
	versions []string
	uses     []Use
	details  string
	short    bool // whether the full text of the advisory could not be loaded
	basis    string
	answer   *Answer
}

func (t *topic) key(repository string) string {
	return strings.Join([]string{repository, t.finding.Component.Ecosystem, t.finding.Component.Name, t.finding.Advisory.ID}, " ")
}

// text is everything the advisory says.
func (t *topic) text() string { return t.finding.Advisory.Summary + "\n" + t.details }

func (t *topic) files() []string {
	files := make([]string, len(t.uses))
	for i, use := range t.uses {
		files[i] = use.File
	}
	return files
}

// Run answers what it can within the budget, the most urgent first. Findings in
// development tools are left out, because their priority is low whatever the
// answer is, unless attackers use the vulnerability or a person asks.
func (t *Triager) Run(ctx context.Context, request Request) (result Result, err error) {
	request.Notes = redact.Text(request.Notes)
	project, err := Open(request.Dir, request.Closed)
	if err != nil {
		return Result{}, err
	}
	defer func() { err = errors.Join(err, project.Close()) }()
	topics := topicsOf(request)
	if t.Details != nil {
		var group errgroup.Group
		group.SetLimit(8)
		for _, item := range topics {
			group.Go(func() error {
				details, err := t.Details(ctx, item.finding.Advisory)
				item.details, item.short = details, err != nil
				return nil
			})
		}
		_ = group.Wait()
	}
	var open []*topic
	for _, item := range topics {
		facts := []string{strings.Join(item.versions, " "), item.text()}
		if request.Notes != "" {
			facts = append(facts, request.Notes)
		}
		for _, accepted := range request.acceptedIn(item.finding.Component) {
			facts = append(facts, accepted.Vulnerability, accepted.Reason)
		}
		sum := sha256.Sum256(fmt.Appendf(nil, "%q", facts))
		item.basis = hex.EncodeToString(sum[:8])
		if item.short {
			item.basis += onlySummary
		}
		if request.Report == "" {
			item.answer = t.recall(project, request.Repository, item)
		}
		if item.answer == nil {
			open = append(open, item)
		}
	}

	var mu sync.Mutex
	var group errgroup.Group
	group.SetLimit(atOnce)
	groups := grouped(open)
	questions := make([]Question, len(groups)) // all of them before any answer changes
	for i, asked := range groups {
		questions[i] = questionAbout(request, asked, topics)
	}
	failed := map[string][]string{} // the packages behind each problem
	for i, asked := range groups {
		group.Go(func() error {
			cost, err := t.ask(ctx, project, request, questions[i], asked)
			mu.Lock()
			defer mu.Unlock()
			result.CostUSD += cost
			if err != nil {
				failed[err.Error()] = append(failed[err.Error()], questions[i].Package)
			}
			return nil
		})
	}
	_ = group.Wait() // problems are part of the result
	for problem, packages := range failed {
		result.Problems = append(result.Problems, few(packages)+": "+problem)
	}
	slices.Sort(result.Problems)
	if err := ctx.Err(); err != nil {
		return result, err
	}
	for _, item := range topics {
		if item.answer == nil {
			result.Waiting++
			continue
		}
		result.Answers = append(result.Answers, *item.answer)
	}
	return result, nil
}

// few names up to three packages and counts the rest.
func few(packages []string) string {
	const most = 3
	slices.Sort(packages)
	packages = slices.Compact(packages)
	if len(packages) <= most {
		return strings.Join(packages, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(packages[:most], ", "), len(packages)-most)
}

// topicsOf groups the findings by package and vulnerability, most urgent first.
func topicsOf(request Request) []*topic {
	findings := slices.Clone(request.Findings)
	Sort(findings, nil)
	var topics []*topic
	index := map[string]*topic{}
	for _, finding := range findings {
		component := finding.Component
		if OnlyInTools(finding) && !request.Asked {
			continue
		}
		item := &topic{finding: finding}
		if known := index[item.key("")]; known != nil {
			item = known
		} else {
			index[item.key("")] = item
			topics = append(topics, item)
		}
		if !slices.Contains(item.versions, component.Version) {
			item.versions = append(item.versions, component.Version)
			slices.Sort(item.versions)
		}
		item.uses = append(item.uses, Use{component.Version, component.Path, component.Scope})
	}
	return topics
}

// grouped splits topics into questions about one package each.
func grouped(topics []*topic) [][]*topic {
	var order []string
	byPackage := map[string][]*topic{}
	for _, item := range topics {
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

// recall returns the saved answer when it still holds: the same versions, the
// same advisory, and proofs that are still true of today's code. An answer that
// had the full text stays when only that text cannot be loaded today.
func (t *Triager) recall(project *Project, repository string, item *topic) *Answer {
	if t.Memory == nil {
		return nil
	}
	saved, known := t.Memory.Answer(item.key(repository))
	if !known || saved.Model != t.Model || !saved.Matches(item.finding) {
		return nil
	}
	advisory := item.text()
	if saved.Basis != item.basis {
		if !item.short || strings.HasSuffix(saved.Basis, onlySummary) || !slices.Equal(saved.Versions, item.versions) {
			return nil
		}
		for _, proof := range saved.Proof { // the missing text named what it searched for
			advisory += "\n" + proof.Search
		}
	}
	limit := MaxAge
	if saved.Verdict == NotSure {
		limit = maxAgeNotSure
	}
	if age := t.Now().Sub(saved.Asked); age < 0 || age >= limit {
		return nil
	}
	checked, err := project.verify(saved, advisory, item.files())
	if err != nil {
		return nil
	}
	return &checked
}

// ask puts one question and checks the answers. What the agent cannot prove, it
// is not sure about. The same goes for what it cannot answer with as much money
// as any run can give it, because every run would pay for that again.
func (t *Triager) ask(ctx context.Context, project *Project, request Request, question Question, open []*topic) (cost float64, err error) {
	budget := t.Budget.take()
	if budget == 0 {
		return 0, nil // it waits for a later run
	}
	defer func() { t.Budget.settle(budget, cost) }()
	most := budget >= t.Budget.most()
	for attempt := 1; ; attempt++ {
		reply, err := t.Asker.Ask(ctx, request.Dir, question, budget-cost)
		cost += reply.CostUSD
		if err != nil {
			if most && errors.Is(err, ErrUnfinished) && ctx.Err() == nil {
				t.giveUp(request, open, func(*topic) string { return "This has no answer yet, because " + err.Error() + "." })
			}
			return cost, err
		}
		refused := map[*topic]string{}
		question.Refused, question.Vulnerabilities = nil, nil
		for _, item := range open {
			if item.answer != nil {
				continue
			}
			answer, err := t.check(project, item, reply.Answers)
			if err == nil {
				item.answer = &answer
				t.save(request.Repository, item)
				continue
			}
			refused[item] = err.Error()
			question.Refused = append(question.Refused, item.finding.Advisory.ID+": "+err.Error())
			question.Vulnerabilities = append(question.Vulnerabilities, describe(item))
		}
		broke := budget-cost < LeastBudget
		switch {
		case len(refused) == 0:
			return cost, nil
		case attempt == attempts, broke && most:
			t.giveUp(request, open, func(item *topic) string {
				return "The agent's answer did not pass Mendwire's checks: " + refused[item] + "."
			})
			return cost, nil
		case broke:
			return cost, nil // the rest waits for a run with more money for it
		}
	}
}

// giveUp saves "not sure" for what has no answer, so that nobody pays for the
// same again before that answer is too old.
func (t *Triager) giveUp(request Request, open []*topic, why func(*topic) string) {
	for _, item := range open {
		if item.answer != nil {
			continue
		}
		reason := redact.Text(tidy(why(item))) // it may quote the agent or its provider
		item.answer = &Answer{Verdict: NotSure, Reach: ReachUnknown, Reason: shorten(reason, maxReason)}
		t.complete(item.answer, item)
		t.save(request.Repository, item)
	}
}

func questionAbout(request Request, open, all []*topic) Question {
	component := open[0].finding.Component
	question := Question{
		Repository: request.Repository, Package: component.Name, Ecosystem: component.Ecosystem,
		Notes: request.Notes, Accepted: request.acceptedIn(component), Report: request.Report,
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
		ID: advisory.ID, Summary: advisory.Summary, Details: shorten(item.details, maxDetails), OfficialRating: advisory.Severity.String(),
		FixedIn: item.finding.FixedVersion, UsedByAttackers: advisory.Exploited != nil || advisory.Briefing != "",
	}
}

func (t *Triager) check(project *Project, item *topic, replies []Answer) (Answer, error) {
	index := slices.IndexFunc(replies, func(a Answer) bool { return a.Vulnerability == item.finding.Advisory.ID })
	if index < 0 {
		return Answer{}, fmt.Errorf("there is no answer about %s", item.finding.Advisory.ID)
	}
	answer := replies[index]
	answer.Reason = tidy(answer.Reason)
	answer.Reach = cmp.Or(answer.Reach, ReachUnknown)
	t.complete(&answer, item)
	return project.verify(answer, item.text(), item.files())
}

// complete fills in what the agent does not decide.
func (t *Triager) complete(answer *Answer, item *topic) {
	component := item.finding.Component
	answer.Vulnerability, answer.Ecosystem, answer.Package = item.finding.Advisory.ID, component.Ecosystem, component.Name
	answer.Versions, answer.Basis, answer.Model, answer.Asked = item.versions, item.basis, t.Model, t.Now().UTC().Truncate(time.Second)
}

func (t *Triager) save(repository string, item *topic) {
	if t.Memory != nil {
		t.Memory.SaveAnswer(item.key(repository), *item.answer)
	}
}

func shorten(text string, limit int) string {
	if runes := []rune(text); len(runes) > limit {
		return string(runes[:limit-1]) + "…"
	}
	return text
}
