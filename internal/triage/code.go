package triage

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/parallel"
	"github.com/yezz123/mendwire/internal/redact"
	"github.com/yezz123/mendwire/internal/report"
	"github.com/yezz123/mendwire/internal/scanner"
	"github.com/yezz123/mendwire/internal/steer"
	"github.com/yezz123/mendwire/internal/traces"
)

// CodeVerdict says whether a place in the project's own code is a mistake.
type CodeVerdict string

// The verdicts about a place. Unclear reads like NotSure.
const (
	Real     CodeVerdict = "real"
	Harmless CodeVerdict = "harmless"
	Unclear              = CodeVerdict(NotSure)
)

// codeVerdicts are the verdicts, as a second agent may give them.
var codeVerdicts = []Verdict{Verdict(Real), Verdict(Harmless), Verdict(Unclear)}

// Judgement is what the agent found out about one place that a rule found in the
// project's own code. Like an Answer, it never hides the place.
type Judgement struct {
	// Rule is the whole name, such as "opengrep/python-sql-injection".
	Rule    string      `json:"rule"`
	File    string      `json:"file"`
	Line    int         `json:"line,omitempty"`
	Verdict CodeVerdict `json:"answer"`
	Reason  string      `json:"reason"`
	// Proof holds lines of the project. A search that finds nothing says too
	// little about a mistake that nobody has described.
	Proof []Proof   `json:"proof,omitempty"`
	Asked time.Time `json:"asked,omitzero"`
	Model string    `json:"model,omitempty"`
	// Unfinished marks an entry in the memory that is no answer, as in Answer.
	Unfinished bool `json:"unfinished,omitempty"`
	// Second is what a second agent says about the answer. It is nil when nobody was
	// asked.
	Second *Second `json:"second_look,omitempty"`
	// Read has the checksum of each file that the agents opened for an answer about an
	// entry. Only the memory keeps it.
	Read map[string]string `json:"read,omitempty"`
}

// Validate checks the form, also of what was saved.
func (j Judgement) Validate() error {
	if !slices.Contains(codeVerdicts, Verdict(j.Verdict)) {
		return fmt.Errorf("the answer must be %q, %q or %q, not %q", Real, Harmless, Unclear, j.Verdict)
	}
	if err := validReason(j.Reason); err != nil {
		return err
	}
	if utf8.RuneCountInString(j.Model) > maxModel {
		return fmt.Errorf("the name of the model is longer than %d characters", maxModel)
	}
	if err := validProof(j.Proof, Verdict(j.Verdict)); err != nil {
		return err
	}
	if slices.ContainsFunc(j.Proof, isSearch) || j.Second != nil && slices.ContainsFunc(j.Second.Proof, isSearch) {
		return errors.New("only lines of the project count as a proof here, and no search")
	}
	if j.Rule == MissingCheck && j.Verdict == Real {
		if err := j.isWay(); err != nil {
			return err
		}
	}
	return j.Second.validate(codeVerdicts...)
}

func isSearch(proof Proof) bool { return proof.Search != "" }

// SecondLook says in a sentence what a second agent thinks of the answer. It is
// empty when nobody was asked.
func (j Judgement) SecondLook() string { return j.Second.about(Verdict(j.Verdict), j.Model) }

// about reports whether the judgement is about a place.
func (j Judgement) about(found model.Weakness) bool {
	return j.Rule == found.ID() && j.File == found.File && j.Line == found.Line
}

// Judged holds what the agent says about the code of one project.
type Judged struct {
	Judgements []Judgement `json:"judgements,omitempty"`
	CostUSD    float64     `json:"cost_usd,omitempty"`
	// Waiting counts places that got no answer in this run.
	Waiting int `json:"waiting,omitempty"`
	// Problems says why, when it is not only the cost limit.
	Problems []string `json:"problems,omitempty"`
	// Notes is as in Result.
	Notes []string `json:"notes,omitempty"`
	// Open lists the places that somebody can still ask about. It is for callers in
	// the same process, like Result.Outcomes.
	Open []model.Weakness `json:"-"`
}

// About returns the judgement about a place, or nil.
func (j Judged) About(found model.Weakness) *Judgement {
	for i := range j.Judgements {
		if j.Judgements[i].about(found) {
			return &j.Judgements[i]
		}
	}
	return nil
}

// With adds what a later request about the same project found out, like
// Result.With.
func (j Judged) With(later Judged) Judged {
	later.CostUSD += j.CostUSD
	later.Problems, later.Notes = united(j.Problems, later.Problems), united(j.Notes, later.Notes)
	if len(later.Judgements)+later.Waiting == 0 {
		later.Judgements, later.Open, later.Waiting = j.Judgements, j.Open, j.Waiting
		return later
	}
	for _, judgement := range j.Judgements {
		if !slices.ContainsFunc(later.Judgements, func(newer Judgement) bool {
			return newer.Rule == judgement.Rule && newer.File == judgement.File && newer.Line == judgement.Line
		}) {
			later.Judgements = append(later.Judgements, judgement)
			later.Waiting--
		}
	}
	later.Open = slices.DeleteFunc(later.Open, func(found model.Weakness) bool { return later.About(found) != nil })
	return later
}

// CodeRequest describes places in a project's own code.
type CodeRequest struct {
	Repository, Dir string
	Found           []model.Weakness
	// These are as in Request.
	Notes, Organization string
	Closed              []string
	Only                func(model.Weakness) bool
}

// CodeQuestion asks about places in one file.
type CodeQuestion struct {
	Repository          string   `json:"-"`
	Models              []string `json:"-"` // as in Question
	File                string
	Places              []Place
	Notes, Organization string   `json:",omitempty"`
	Refused             []string `json:",omitempty"`
}

// Place is one line that a rule found.
type Place struct {
	// Number stands for the place in the answer.
	Number        int
	Rule, Problem string
	Line          int
	// Code is the line with those around it, each with its number.
	Code string
}

// CodeReply is what the agent answers. The numbers of the places are the keys.
type CodeReply struct {
	Judgements map[int]Judgement
	CostUSD    float64
	// Files are those that the agent opened, or nil when nobody knows that.
	Files []string
	// Model and Notes are as in Reply.
	Model string
	Notes []string
}

// CodeAsker asks the agent about places in the checkout in dir, as an Asker does
// about vulnerabilities.
type CodeAsker interface {
	AskAboutCode(ctx context.Context, dir string, question CodeQuestion, budgetUSD float64) (CodeReply, error)
}

// CodeMemory keeps judgements between runs.
type CodeMemory interface {
	Judgement(key string) (Judgement, bool)
	SaveJudgement(key string, judgement Judgement)
}

// Judge asks the agent about places in a project's own code, checks its answers
// and remembers them. Most places come from a rule. The others are entries, which an
// Explorer brings.
type Judge struct {
	Asker CodeAsker
	// Doubter lets a second agent try to prove each new "harmless" wrong, and for
	// entries each "real". Without it, nobody looks twice.
	Doubter CodeDoubter
	// Models and BackupWhenNotSure are as in Triager.
	Models            []string
	BackupWhenNotSure bool
	// Budget can be the one of a Triager, so that both together keep to it.
	Budget *Budget
	Steer  *steer.Control // as for a Triager
	Memory CodeMemory     // may be nil
	Now    func() time.Time
}

// aroundPlace is how many lines before and after a place are in the question.
// They often hold the answer, and then the agent has to read nothing else.
const (
	aroundPlace  = 12
	maxPlaceLine = 400 // characters
)

// place is one line to ask about.
type place struct {
	found     model.Weakness
	code      string
	key       string
	judgement *Judgement
	refused   string // why the agent's last answer did not count
	rejected  string // the same, once a model has used all its tries
	by        string // which model that was
	notes     []string
	files     []string // that the agents opened for the answer, as in opened
}

// pressing is like that of a topic.
func (p *place) pressing() bool { return p.found.Severity == model.SeverityCritical }

// Run asks about as many places as the budget allows, the most severe first. When
// the context ends, it returns what was answered until then.
func (j *Judge) Run(ctx context.Context, request CodeRequest) (result Judged, err error) {
	if len(request.Found) == 0 {
		return Judged{}, nil
	}
	request.Notes, request.Organization = redact.Text(request.Notes), redact.Text(request.Organization)
	project, err := Open(request.Dir, request.Closed)
	if err != nil {
		return Judged{}, err
	}
	defer func() { err = errors.Join(err, project.Close()) }()
	return j.run(ctx, project, request)
}

func (j *Judge) run(ctx context.Context, project *Project, request CodeRequest) (result Judged, err error) {
	problems := map[string][]string{} // the files behind each problem
	var places []*place
	for _, found := range request.Found {
		item := &place{found: found}
		places = append(places, item)
		if item.code, err = project.around(found); err != nil {
			problems[err.Error()] = append(problems[err.Error()], found.File)
			continue
		}
		item.key = request.key(item)
		var waits string
		if item.judgement, waits = j.recall(project, item); waits != "" {
			item.key = ""
			problems[waits] = append(problems[waits], found.File)
		}
	}
	groups := inFiles(slices.DeleteFunc(slices.Clone(places), func(item *place) bool {
		return request.Only != nil && !request.Only(item.found)
	}))
	var mu sync.Mutex
	money, asked := j.Budget.inTurn(len(groups)), map[string]int{}
	for _, group := range groups {
		asked[group[0].found.File]++
	}
	_ = parallel.Run(ctx, len(groups), atOnce, func(ctx context.Context, i int) error {
		file := groups[i][0].found.File
		job := steer.Job{Kind: steer.Code, Repository: request.Repository, Subject: file, MostUSD: float64(asked[file]) * j.Budget.Most()}
		if groups[i][0].entry() {
			job = j.search(request.Repository)
		}
		budget, err := money.allowed(ctx, j.Steer, job, i, slices.ContainsFunc(groups[i], (*place).pressing))
		if err != nil {
			return nil // the overview of the run says so
		}
		cost, err := j.ask(ctx, project, request, groups[i], budget)
		mu.Lock()
		defer mu.Unlock()
		result.CostUSD += cost
		if err != nil {
			problem := redact.Text(err.Error()) // a provider may repeat the key that it refuses
			problems[problem] = append(problems[problem], groups[i][0].found.File)
		}
		return nil // what goes wrong is in the problems
	})
	for _, item := range places {
		if item.judgement == nil {
			result.Waiting++
			if item.key != "" {
				result.Open = append(result.Open, item.found)
			}
			continue
		}
		result.Judgements = append(result.Judgements, *item.judgement)
	}
	result.Problems = byPackage(problems)
	notes := map[string][]string{}
	for _, item := range places {
		for _, note := range item.notes {
			notes[note] = append(notes[note], item.found.File)
		}
	}
	result.Notes = byPackage(notes)
	return result, ctx.Err()
}

// key stands for a place in the memory. The agent looks again when the code
// around it changes, or what people wrote about the project.
func (r CodeRequest) key(item *place) string {
	facts := []string{item.found.Title, r.Notes}
	for line := range strings.Lines(item.code) {
		_, text, _ := strings.Cut(line, ": ") // the number changes with every edit above it
		facts = append(facts, tidy(text))
	}
	sum := sha256.Sum256(fmt.Appendf(nil, "%q", facts))
	return strings.Join([]string{r.Repository, item.found.ID(), item.found.File, hex.EncodeToString(sum[:8])}, " ")
}

// inFiles splits the places to ask about into groups in one file each. An entry is a
// question of its own, because the way from there can lead through the whole project.
func inFiles(places []*place) [][]*place {
	open := slices.DeleteFunc(slices.Clone(places), func(item *place) bool { return item.key == "" || item.judgement != nil && !item.unproven() })
	slices.SortStableFunc(open, func(a, b *place) int { return cmp.Compare(b.found.Severity, a.found.Severity) })
	var order []string
	byFile := map[string][]*place{}
	for _, item := range open {
		if byFile[item.found.File] == nil {
			order = append(order, item.found.File)
		}
		byFile[item.found.File] = append(byFile[item.found.File], item)
	}
	var groups [][]*place
	for _, name := range order {
		together := perQuestion
		if byFile[name][0].entry() {
			together = 1
		}
		groups = slices.AppendSeq(groups, slices.Chunk(byFile[name], together))
	}
	return groups
}

// around returns a place with the lines before and after it.
func (p *Project) around(found model.Weakness) (string, error) {
	name := path.Clean(filepath.ToSlash(found.File))
	if _, closed := p.closed[name]; closed {
		return "", errors.New("the agent must not read this file, because it seems to hold a secret")
	}
	data, err := p.text(name)
	if err != nil {
		return "", err
	}
	lines := strings.Split(string(data), "\n")
	if found.Line < 1 || found.Line > len(lines) {
		return "", errors.New("the line is not in the file")
	}
	var code strings.Builder
	for i := max(1, found.Line-aroundPlace); i <= min(len(lines), found.Line+aroundPlace); i++ {
		fmt.Fprintf(&code, "%d: %s\n", i, report.Shorten(strings.TrimRight(lines[i-1], "\r"), maxPlaceLine))
	}
	return redact.Text(code.String()), nil
}

// recall returns the saved judgement when it still holds. Without one, it can say
// why it is better not to ask today.
func (j *Judge) recall(project *Project, item *place) (judgement *Judgement, waits string) {
	if j.Memory == nil {
		return nil, ""
	}
	saved, known := j.Memory.Judgement(item.key)
	if !known || !oneOf(j.Models, saved.Model) {
		return nil, ""
	}
	limit := MaxAge
	if saved.Verdict == Unclear || saved.Second.missing() { // or somebody should still look
		limit = maxAgeNotSure
	}
	if item.entry() && saved.Verdict != Harmless { // the repair can be in a file that no agent opened
		limit = maxAgeNotSure
	}
	if age := j.Now().Sub(saved.Asked); age < 0 || age >= limit {
		return nil, ""
	}
	if item.entry() && !saved.Unfinished && !project.unchanged(saved.Read) {
		return nil, ""
	}
	if saved.Unfinished {
		return nil, fmt.Sprintf("the agent did not finish on %s, so it tries again on %s",
			saved.Asked.Format(time.DateOnly), saved.Asked.Add(limit).Format(time.DateOnly))
	}
	saved.Second = saved.Second.still(project)
	if checked, err := project.judge(saved, item.found); err == nil {
		item.files = slices.Collect(maps.Keys(checked.Read))
		return &checked, ""
	}
	return nil, ""
}

// ask puts one question, and saves the answers after the second look, in the way of
// Triager.ask.
func (j *Judge) ask(ctx context.Context, project *Project, request CodeRequest, open []*place, budget float64) (cost float64, err error) {
	if budget == 0 {
		return 0, nil // it waits for a later run
	}
	defer func() { j.Budget.settle(budget, cost) }()
	ctx, span := traces.Begin(ctx, request.Repository, "question: "+open[0].found.File)
	span.Set(traces.Given, request.question(open))
	defer func() {
		judgements := []Judgement{}
		for _, item := range open {
			if item.judgement != nil {
				judgements = append(judgements, *item.judgement)
			}
		}
		span.Set(traces.CameOut, judgements)
		span.End(err)
	}()
	cost, err = j.answer(ctx, project, request, slices.DeleteFunc(slices.Clone(open), func(item *place) bool { return item.judgement != nil }), budget, span)
	again, unseen := j.lookAgain(ctx, project, request, open, forSecond(budget-cost, err), span)
	if cost += again; unseen != nil && open[0].entry() { // without a second look, nobody sees the answer
		err = errors.Join(err, unseen)
	}
	for _, item := range open {
		if item.judgement != nil {
			if item.entry() {
				item.judgement.Read = project.behind(item)
			}
			j.save(item, *item.judgement)
		}
	}
	return cost, err
}

// answer lets the agent answer a question, in the way of Triager.answer: when it stays
// unsure, the next model can try.
func (j *Judge) answer(ctx context.Context, project *Project, request CodeRequest, open []*place, budget float64, span *traces.Span) (cost float64, err error) {
	if len(open) == 0 { // only the second agent has to look
		return 0, nil
	}
	most := budget >= j.Budget.Most()
	models := j.Models
	for {
		spent, by, err := j.askOne(ctx, project, request, open, models, budget-cost, most, span)
		cost += spent
		unsure := slices.DeleteFunc(slices.Clone(open), func(item *place) bool { return item.judgement != nil && item.judgement.Verdict != Unclear })
		next := after(models, by)
		if !j.BackupWhenNotSure || len(unsure) == 0 || len(next) == 0 || !undecided(err) || budget-cost < LeastBudget || ctx.Err() != nil {
			return cost, j.conclude(ctx, open, by, most, err)
		}
		for _, item := range unsure {
			item.refused = "" // the next model has not said anything yet
		}
		open, models = unsure, next
	}
}

// askOne asks a question, and once more about what did not pass the checks. It
// returns who answered.
func (j *Judge) askOne(ctx context.Context, project *Project, request CodeRequest, open []*place, models []string, budget float64, most bool, span *traces.Span) (cost float64, by string, err error) {
	for attempt := 1; ; attempt++ {
		question := request.question(open)
		question.Models = models
		reply, err := j.Asker.AskAboutCode(ctx, request.Dir, question, budget-cost)
		cost += reply.CostUSD
		by = reply.Model
		open[0].notes = append(open[0].notes, reply.Notes...) // all are in one file
		if err != nil {
			return cost, by, err
		}
		opened(open, reply)
		var left []*place
		for i, item := range open {
			judgement, err := j.checked(project, item, i+1, reply, span)
			if err != nil {
				item.refused = err.Error()
				left = append(left, item)
				continue
			}
			item.judgement = &judgement // it is saved after the second look
		}
		open = left
		broke := budget-cost < LeastBudget
		switch {
		case len(open) == 0:
			return cost, by, nil
		case attempt == attempts, broke && most:
			for _, item := range open {
				item.rejected, item.by = item.refused, by
			}
			return cost, by, nil
		case broke:
			return cost, by, nil // the rest waits for a run with more money for it
		}
		models = from(models, by) // the same one hears what was wrong
	}
}

// conclude ends the places without an answer when nobody else is asked, in the way of
// Triager.conclude.
func (j *Judge) conclude(ctx context.Context, places []*place, by string, most bool, problem error) error {
	open := 0
	for _, item := range places {
		switch {
		case item.judgement != nil:
		case item.rejected != "":
			reason := redact.Text(tidy("The agent's answer did not pass Mendwire's checks: " + item.rejected)) // it may quote the agent
			judgement := j.complete(item, Judgement{Verdict: Unclear, Reason: report.Shorten(strings.TrimRight(reason, ".")+".", maxReason)}, item.by)
			item.judgement = &judgement
		default:
			open++
			if errors.Is(problem, ErrUnfinished) && most && ctx.Err() == nil || errors.Is(problem, steer.ErrStopped) {
				j.save(item, j.complete(item, Judgement{Verdict: Unclear, Unfinished: true}, by))
			}
		}
	}
	if problem != nil && open == 0 {
		places[0].notes = append(places[0].notes, noBackup(problem))
		return nil
	}
	return problem
}

// checked looks up what the agent says about the place with a number, as a step in the
// span that a person can see.
func (j *Judge) checked(project *Project, item *place, number int, reply CodeReply, span *traces.Span) (Judgement, error) {
	check := span.Child(traces.Work, fmt.Sprintf("%splace %d", checks, number))
	judgement, known := reply.Judgements[number]
	check.Set(traces.Given, judgement)
	err := fmt.Errorf("there is no answer about place %d", number)
	if known {
		judgement, err = project.judge(Judgement{Verdict: judgement.Verdict, Reason: tidy(judgement.Reason), Proof: judgement.Proof}, item.found)
	}
	check.End(err)
	return j.complete(item, judgement, reply.Model), err
}

// question asks about places in one file. The second time, it says what was wrong
// with the last answers.
func (r CodeRequest) question(open []*place) CodeQuestion {
	question := CodeQuestion{Repository: r.Repository, File: open[0].found.File, Notes: r.Notes, Organization: r.Organization}
	for i, item := range open {
		question.Places = append(question.Places, Place{i + 1, item.found.ID(), item.found.Title, item.found.Line, item.code})
		if item.refused != "" {
			question.Refused = append(question.Refused, fmt.Sprintf("place %d: %s", i+1, item.refused))
		}
	}
	return question
}

// complete fills in what the agent does not decide, such as who it is.
func (j *Judge) complete(item *place, judgement Judgement, by string) Judgement {
	judgement.Rule, judgement.File, judgement.Line = item.found.ID(), item.found.File, item.found.Line
	judgement.Asked, judgement.Model = j.Now().UTC().Truncate(time.Second), by
	return judgement
}

func (j *Judge) save(item *place, judgement Judgement) {
	if j.Memory != nil {
		j.Memory.SaveJudgement(item.key, judgement)
	}
}

// judge looks up every proof of a judgement and returns it with the lines
// corrected. The line that a rule found cannot show by itself that it is
// harmless: something else has to.
func (p *Project) judge(judgement Judgement, found model.Weakness) (Judgement, error) {
	judgement.Rule, judgement.File, judgement.Line = found.ID(), found.File, found.Line // the line may have moved since
	if judgement.Verdict == Unclear {
		judgement.Proof = p.holding(slices.DeleteFunc(slices.Clone(judgement.Proof), isSearch))
		return judgement, judgement.Validate()
	}
	if err := judgement.Validate(); err != nil {
		return judgement, err
	}
	proofs := make([]Proof, len(judgement.Proof))
	elsewhere := false
	for i, proof := range judgement.Proof {
		line, err := p.line(proof)
		if err != nil {
			return judgement, err
		}
		if !p.shows(line.File) {
			return judgement, fmt.Errorf("%s is documentation, an installed package or a list of packages, so it does not show what the code does", line.File)
		}
		proofs[i] = line
		elsewhere = elsewhere || line.File != found.File || line.Line != found.Line
	}
	if judgement.Verdict == Harmless && !elsewhere {
		if found.Tool == scanner.Access {
			return judgement, errors.New("the place itself does not show who may use it, so also quote the line that checks that, or that shows why nobody can do harm")
		}
		return judgement, errors.New("the line that the rule found does not show that it is harmless, so quote the line that does")
	}
	judgement.Proof = proofs
	return judgement, nil
}

// Table lists what the agent says about the places that still count, the real
// mistakes first, in at most size characters. It returns "" when there is none.
func (j Judged) Table(repository, commit string, found []model.Weakness, size int) string {
	kinds := []struct {
		verdict CodeVerdict
		text    string
	}{{Real, "real"}, {Unclear, "not sure"}, {Harmless, "harmless, not confirmed"}}
	// With several models, people want to know whose answer they read.
	named := mixed(j.Judgements)
	var rows []string
	for _, kind := range kinds {
		for _, place := range found {
			index := slices.IndexFunc(j.Judgements, func(one Judgement) bool { return one.about(place) })
			if index < 0 || j.Judgements[index].Verdict != kind.verdict {
				continue
			}
			rows = append(rows, fmt.Sprintf("| %s | %s | %s | %s |\n", kind.text, linkTo(repository, commit, place.File, place.Line), report.Code(place.Rule), j.Judgements[index].why(repository, commit, named)))
		}
	}
	return fitting("| The agent says | Where | Problem | Why |\n| --- | --- | --- | --- |\n", rows, size)
}

// mixed reports whether several models gave the answers.
func mixed(judgements []Judgement) bool {
	return slices.ContainsFunc(judgements, func(one Judgement) bool { return one.Model != judgements[0].Model })
}

func linkTo(repository, commit, file string, line int) string {
	return report.Link(fmt.Sprintf("%s:%d", file, line), report.FileURL(repository, commit, file, line))
}

// why returns the reason and the second look, with links to the proofs, and on demand
// who gave the answer.
func (j Judgement) why(repository, commit string, named bool) string {
	links := func(proofs []Proof) string {
		var texts []string
		for _, proof := range proofs {
			texts = append(texts, linkTo(repository, commit, proof.File, proof.Line))
		}
		if len(texts) == 0 {
			return ""
		}
		return " See " + strings.Join(texts, ", ")
	}
	why := report.Escape(j.Reason) + links(j.Proof)
	if named && j.Model != "" {
		why += " Answered by " + report.Code(j.Model) + "."
	}
	if second := j.SecondLook(); second != "" {
		why += "<br>" + report.Escape(second) + links(j.Second.Proof)
	}
	return why
}

// fitting returns a table with as many rows as fit, and says how many are left out.
func fitting(head string, rows []string, size int) string {
	if len(rows) == 0 {
		return ""
	}
	table, shown := head, 0
	for _, row := range rows {
		if len(table)+len(row) > size {
			break
		}
		table += row
		shown++
	}
	if more := len(rows) - shown; more > 0 {
		table += fmt.Sprintf("\nand %s.\n", report.Count(more, "more answer"))
	}
	return table
}
