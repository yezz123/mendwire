// Package eval measures how well the triage agent answers. It asks the agent
// about questions that people labelled, at the commit that they labelled, in
// several ways called arms, and grades every answer. Each question keeps the
// advisory as it was when it was frozen, so a run does not depend on today's
// feeds. Nothing in a project runs: the eval only reads its dependency files.
package eval

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/yezz123/mendwire/internal/agent"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/gitx"
	"github.com/yezz123/mendwire/internal/grade"
	"github.com/yezz123/mendwire/internal/inventory"
	"github.com/yezz123/mendwire/internal/memory"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/parallel"
	"github.com/yezz123/mendwire/internal/triage"
)

// Kind says which run it is. It decides the questions, the arms, how often
// each is asked, and the budget.
type Kind string

// The kinds of run.
const (
	// Weekly asks every question that is not held out, once, with every arm of the
	// configuration.
	Weekly Kind = grade.KindWeekly
	// Monthly asks every question, the held-out ones too, three times, with
	// every arm of the configuration.
	Monthly Kind = grade.KindMonthly
	// Change checks a pull request cheaply: the enriched questions that are not
	// held out, once, with the arms single and team.
	Change Kind = grade.KindChange
)

// repeats is how often a run of this kind asks each question.
func (k Kind) repeats() int {
	if k == Monthly {
		return 3
	}
	return 1
}

// takes reports whether a run of this kind asks a question.
func (k Kind) takes(q grade.Question) bool {
	switch k {
	case Monthly:
		return true
	case Change:
		return !q.HeldOut && q.Pool == grade.PoolEnriched
	default:
		return !q.HeldOut
	}
}

// asks says in words which questions a run of this kind takes.
func (k Kind) asks() string {
	switch k {
	case Monthly:
		return "every question"
	case Change:
		return `only questions with "pool": "enriched" that are not held out`
	default:
		return "only questions that are not held out"
	}
}

// Runner runs an eval of the repositories in a configuration that have
// answers.
type Runner struct {
	Config config.Config
	// Dir is the folder of the configuration. The answer files and their
	// patches are read from it.
	Dir  string
	Kind Kind
	// Host builds what a model needs. It gets the configuration of the arm, a
	// memory folder or "", the facts to plant, and a trace to fill, and must use
	// them as they are: the eval never uses the team memory of the computer.
	Host func(cfg config.Config, folder string, plant []memory.Fact, trace *agent.Trace) agent.Host
	// Clone checks out one commit of a configured repository into dir, which
	// does not exist yet.
	Clone func(ctx context.Context, repository, commit, dir string) error
	// Secrets returns the files of a checkout that hold a secret, so that they
	// stay closed to every model, as in a run. It is asked once for each checkout.
	// When it fails, no model sees anything of the repository. Without it, nobody
	// looks for secrets. The log shows its error, which must not quote one.
	Secrets func(ctx context.Context, repository config.Repository, dir string) (closed []string, err error)
	// Git applies the patches of made questions.
	Git execx.Runner
	// Now tells the time. Without it, the eval uses the clock.
	Now func() time.Time
	// Log hears what went wrong. It may be nil.
	Log *slog.Logger
	// Mendwire is the version of Mendwire, for the results.
	Mendwire string
}

// target is a repository with answers, and the questions that this run asks.
type target struct {
	repository config.Repository
	file       grade.File
	// folder holds the answer file. The paths of patches start there.
	folder    string
	questions []grade.Question
}

// place is a folder with a project in it, and what the project uses.
type place struct {
	dir        string
	components []model.Component
	// closed lists the files with secrets, which no model may see.
	closed []string
	// failed says why nobody can be asked about this folder, or is empty.
	failed grade.Reason
}

// cutShort reports whether a folder failed while the run was being stopped, which
// is then why. A crash is never the fault of the stop.
func (p *place) cutShort(ctx context.Context) bool {
	return p.failed != "" && p.failed != grade.ReasonCrashed && ctx.Err() != nil
}

// checkout is the one copy of a repository that a run makes, and the patched
// copies for its made questions.
type checkout struct {
	place
	made map[string]*place
}

// run is one eval in progress. Slots run one after the other, so nothing here
// needs a lock.
type run struct {
	Runner
	budget *triage.Budget
	// limit is what the run may spend, and spent what it has spent.
	limit, spent float64
	// stopped says that nothing more is asked: the context ended or the money
	// ran out. It never goes back.
	stopped   bool
	root      string // a temporary folder for checkouts, copies and memories
	checkouts map[string]*checkout
	copies    int
	// tapes have the answers of the arm single in this repeat, by model.
	tapes map[string]*tape
}

// Ready says which model cannot run which arm of this run, or returns nil. Run
// goes on when the model fails, so ask this first: without a key, a run would
// clone everything and answer nothing. A graph that cannot be made is no reason,
// because it costs only the arm that is about it.
func (r Runner) Ready() error {
	for _, modelName := range r.Config.EvalModels() {
		for _, name := range r.arms() {
			a := armNamed(name)
			if a.constant {
				continue
			}
			host := r.Host(r.configFor(modelName, a), "", nil, nil)
			err := (&agent.Reader{Host: host}).Ready()
			if a.blind {
				err = (&agent.BlindReader{Host: host}).Ready()
			}
			if err != nil {
				return fmt.Errorf("%s cannot run the arm %s: %w", modelName, name, err)
			}
		}
		if r.plans() {
			if err := r.planner(modelName).Ready(); err != nil {
				return fmt.Errorf("eval.plan cannot run: %w", err)
			}
		}
	}
	return nil
}

// Run asks the questions of every repository with answers, and returns the
// results, summarized and ready to write. The order is repeat, repository,
// model, arm, so a hard stop cuts the last repeat and not one late arm. When
// the context ends or the money runs out, it returns what finished, marks the
// rest as stopped and still returns no error. A crash ends the work on one
// repository, and the others go on. It fails only before it asks anything: when
// an answer file cannot be read, or when no question is for this kind of run.
func (r Runner) Run(ctx context.Context) (grade.Results, error) {
	limit, err := MaxCost(r.Config, r.Kind)
	if err != nil {
		return grade.Results{}, err
	}
	budget := triage.NewBudget(limit)
	if err := budget.LimitQuestion(r.Config.Triage.MaxQuestionUSD); err != nil {
		return grade.Results{}, err
	}
	if r.Host == nil || r.Clone == nil {
		return grade.Results{}, errors.New("the eval needs a way to build hosts and to clone repositories")
	}
	arms := r.arms()
	if len(arms) == 0 {
		return grade.Results{}, fmt.Errorf("eval.arms has neither %s nor %s, and a %s run has no other arm", armSingle, armTeam, Change)
	}
	targets, files, err := r.targets()
	if err != nil {
		return grade.Results{}, err
	}
	root, err := os.MkdirTemp("", "mendwire-eval-")
	if err != nil {
		return grade.Results{}, err
	}
	defer os.RemoveAll(root)

	s := &run{Runner: r, budget: budget, limit: limit, root: root, checkouts: map[string]*checkout{}}
	results := grade.Results{Kind: string(r.Kind), Mendwire: r.Mendwire, Started: s.now().UTC()}
	for _, modelName := range r.Config.EvalModels() {
		if !slices.Contains(results.Models, modelName) { // a model listed twice would make two slots with one name
			results.Models = append(results.Models, modelName)
		}
		if modelName == config.Mix {
			results.Mix = r.Config.Mixture()
		}
	}
	for _, t := range targets {
		results.Repositories = append(results.Repositories, grade.RepositoryResult{Name: t.repository.Name, Commit: t.file.Commit})
	}
	for repeat := 1; repeat <= r.Kind.repeats(); repeat++ {
		s.tapes = map[string]*tape{}
		for i, t := range targets {
			for _, modelName := range results.Models {
				for _, armName := range arms {
					slots := s.slots(ctx, t, modelName, armNamed(armName), repeat)
					results.Repositories[i].Slots = append(results.Repositories[i].Slots, slots...)
				}
			}
		}
		for _, modelName := range results.Models {
			if compared, ok := s.comparePlans(ctx, modelName, repeat); ok {
				results.Plans = append(results.Plans, compared)
			}
		}
	}
	grade.Summarize(&results, files)
	return results, nil
}

// MaxCost returns what an eval of a kind may spend.
func MaxCost(cfg config.Config, kind Kind) (float64, error) {
	budgets := cfg.Eval.MaxBudgetUSD
	limit, known := map[Kind]float64{Weekly: budgets.Weekly, Monthly: budgets.Monthly, Change: budgets.Change}[kind]
	switch {
	case !known:
		return 0, fmt.Errorf("%q is no kind of eval: use %s, %s or %s", kind, Weekly, Monthly, Change)
	case limit <= 0:
		return 0, fmt.Errorf("eval.max_budget_usd.%s must be positive", kind)
	}
	return limit, nil
}

// targets reads the answer file of every repository that has one. Every
// question needs its label, because an answer cannot be graded without one.
// The files are keyed by the names that the results use.
func (r Runner) targets() ([]*target, map[string]grade.File, error) {
	root, err := os.OpenRoot(r.Dir)
	if err != nil {
		return nil, nil, err
	}
	defer root.Close()
	var targets []*target
	files := map[string]grade.File{}
	for _, repository := range r.Config.Repositories {
		if repository.Answers == "" {
			continue
		}
		file, err := grade.Load(root, repository.Answers)
		if err == nil {
			err = file.Validate(true)
		}
		if err != nil {
			return nil, nil, fmt.Errorf("the answers of %s: %w", repository.Name, err)
		}
		t := &target{repository: repository, file: file, folder: filepath.Join(r.Dir, filepath.Dir(filepath.FromSlash(repository.Answers)))}
		for _, q := range file.Questions {
			if r.Kind.takes(q) {
				t.questions = append(t.questions, q)
			}
		}
		targets = append(targets, t)
		files[repository.Name] = file
	}
	if len(targets) == 0 {
		return nil, nil, errors.New("no repository in the configuration has answers")
	}
	if !slices.ContainsFunc(targets, func(t *target) bool { return len(t.questions) > 0 }) {
		return nil, nil, fmt.Errorf("no repository has a question to ask: a %s run asks %s", r.Kind, r.Kind.asks())
	}
	return targets, files, nil
}

func (r Runner) now() time.Time {
	if r.Now == nil {
		return time.Now()
	}
	return r.Now()
}

func (r Runner) log() *slog.Logger {
	return cmp.Or(r.Log, slog.New(slog.DiscardHandler))
}

// halted reports whether nothing more may be asked: the context ended, or less
// is left than a question needs.
func (s *run) halted(ctx context.Context) bool {
	if ctx.Err() != nil || s.limit-s.spent < triage.LeastBudget {
		s.stopped = true
	}
	return s.stopped
}

// survive does work on a repository, whose checkout s.checkouts already has. A
// crash is logged, and ends the asking about that repository, but not the run: the
// files of a project can hold anything, and the answers about the others are paid
// for. It reports whether the work came to its end.
func (s *run) survive(t *target, work func()) (alive bool) {
	defer func() {
		value := recover()
		if value == nil {
			return
		}
		crash := parallel.NewCrash(value)
		said := fmt.Sprint(crash.Value)
		if _, hidden := mayName(t.file.Questions); hidden > 0 { // it can name anything
			said = "not shown, because some questions are held out"
		}
		s.log().Error("Mendwire crashed, so please report this", "repository", t.repository.Name, "error", said, "stack", crash.Stack)
		s.checkouts[t.repository.Name].failed = grade.ReasonCrashed
	}()
	work()
	return true
}

// checkout returns the checkout of a repository, and makes it the first time.
// A failed checkout stays failed for the whole run.
func (s *run) checkout(ctx context.Context, t *target) *checkout {
	name := t.repository.Name
	if c := s.checkouts[name]; c != nil {
		return c
	}
	c := &checkout{made: map[string]*place{}}
	s.checkouts[name] = c
	c.dir = filepath.Join(s.root, fmt.Sprintf("repository-%d", len(s.checkouts)))
	s.survive(t, func() {
		var err error
		if c.failed, err = s.prepare(ctx, t, &c.place); err != nil {
			s.log().Warn("the eval could not check out a repository", "repository", name, "commit", t.file.Commit, "reason", c.failed, "error", err)
		}
	})
	return c
}

// prepare clones a repository, lists what it uses and finds its secrets. With an
// error, it also returns the reason for the results.
func (s *run) prepare(ctx context.Context, t *target, at *place) (grade.Reason, error) {
	err := s.Clone(ctx, t.repository.Name, t.file.Commit, at.dir)
	if err != nil {
		return grade.ReasonCheckoutFailed, err
	}
	if at.components, err = s.inventory(t, at.dir, false); err != nil {
		return grade.ReasonInventoryFailed, err
	}
	if s.Secrets == nil {
		return "", nil
	}
	if at.closed, err = s.Secrets(ctx, t.repository, at.dir); err != nil {
		return grade.ReasonSecretsUnknown, err
	}
	return "", nil
}

// patched returns a copy of the checkout with the patch of a made group
// applied, and makes it the first time. After a crash, it returns the checkout,
// which nobody is asked about any more.
func (s *run) patched(ctx context.Context, t *target, c *checkout, group []grade.Question) *place {
	if c.failed != "" {
		return &c.place
	}
	key, patch := unit(group[0]), group[0].Made.Patch
	if p := c.made[key]; p != nil {
		return p
	}
	_, hidden := mayName(group)
	s.copies++
	p := &place{dir: filepath.Join(s.root, fmt.Sprintf("made-%d", s.copies)), closed: c.closed}
	c.made[key] = p
	alive := s.survive(t, func() {
		err := os.CopyFS(p.dir, os.DirFS(c.dir))
		if err == nil {
			err = s.apply(ctx, t, patch, p.dir)
		}
		if err != nil {
			p.failed = grade.ReasonPatchFailed
		} else if p.components, err = s.inventory(t, p.dir, hidden > 0); err != nil {
			p.failed = grade.ReasonInventoryFailed
		}
		switch {
		case err == nil:
		case hidden > 0: // the error can name the patch
			s.log().Warn("the eval could not make a patched copy", "repository", t.repository.Name, "reason", p.failed, "held_out", hidden)
		default:
			s.log().Warn("the eval could not make a patched copy", "repository", t.repository.Name, "reason", p.failed, "patch", patch, "error", err)
		}
	})
	if !alive {
		return &c.place
	}
	return p
}

// apply applies a patch to the project in dir. It reads the patch through the
// folder of the answer file, so that a link in there cannot lead to a file
// outside.
func (s *run) apply(ctx context.Context, t *target, patch, dir string) error {
	if s.Git == nil {
		return errors.New("the eval has no Git to apply patches with")
	}
	folder, err := os.OpenRoot(t.folder)
	if err != nil {
		return err
	}
	defer folder.Close()
	text, err := folder.ReadFile(filepath.FromSlash(patch))
	if err != nil {
		return err
	}
	inside := dir + ".patch"
	if err := os.WriteFile(inside, text, 0o600); err != nil { //nolint:gosec // the run made this folder itself, and its name has a number and nothing from outside
		return err
	}
	return gitx.Open(s.Git, dir).Apply(ctx, inside)
}

// inventory lists what the project in dir uses. It reads files only. With
// hidden, dir is about a held-out question, and the log only counts the problems.
func (s *run) inventory(t *target, dir string, hidden bool) ([]model.Component, error) {
	found, err := inventory.Project(dir, s.Config.Reading(t.repository))
	switch {
	case len(found.Problems) == 0:
	case hidden:
		s.log().Warn("the eval could not read every dependency file", "repository", t.repository.Name, "problems", len(found.Problems))
	default:
		s.log().Warn("the eval could not read every dependency file", "repository", t.repository.Name, "problems", found.Problems)
	}
	return found.Components, err
}

// mayName returns the questions that a log may name, and counts the held-out
// ones. Whoever works on the agent reads the logs, and must not learn from them
// what is held out.
func mayName(questions []grade.Question) (named []grade.Question, hidden int) {
	for _, q := range questions {
		if q.HeldOut {
			hidden++
			continue
		}
		named = append(named, q)
	}
	return named, hidden
}
