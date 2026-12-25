// Package pipeline checks many repositories and prepares their updates. It
// reads from GitHub but never writes to it.
package pipeline

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/agent"
	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/fix"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/gitx"
	"github.com/yezz123/mendwire/internal/glob"
	"github.com/yezz123/mendwire/internal/inventory"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/parallel"
	"github.com/yezz123/mendwire/internal/scan"
	"github.com/yezz123/mendwire/internal/scanner"
	"github.com/yezz123/mendwire/internal/source"
	"github.com/yezz123/mendwire/internal/steer"
	"github.com/yezz123/mendwire/internal/triage"
)

// Pipeline runs the whole read-only part of Mendwire.
type Pipeline struct {
	Config config.Config
	Engine *scan.Engine
	Runner execx.Runner
	Images fix.Images
	Agent  *agent.Agent
	// Triager finds out which findings matter. It may be nil.
	Triager *triage.Triager
	// Judge finds out which mistakes in the code are real. It may be nil.
	Judge *triage.Judge
	// Planner decides about the order of the work on all repositories. It may be
	// nil, and does nothing without a Triager.
	Planner Planner
	// Explorer looks for missing access checks, which no rule can find. It may be nil.
	Explorer *triage.Explorer
	// Corrections is what people wrote about earlier answers.
	Corrections triage.Corrections
	// CloneURL returns the address of a repository.
	CloneURL func(name string) string
	// ReadToken returns the token for the repositories of an owner, or "" when
	// they are public. A run can take longer than a token lasts. It may be nil.
	ReadToken func(ctx context.Context, owner string) (string, error)
	// GitHub reads the pull requests that are already there. Without it, every
	// update is prepared again.
	GitHub *github.Client
	// Memory may be nil.
	Memory *Memory
	// Scanner runs other tools. It may be nil.
	Scanner *scanner.Scanner
	Log     *slog.Logger
	// Steer, when set, lets a person say yes to jobs, stop them and tell the lead
	// something.
	Steer *steer.Control
	// Checked, when set, hears of each repository as soon as it is done. Several
	// can be done at the same time.
	Checked func(bundle.Repository)
}

// Run checks every configured repository and writes a bundle to dir. One
// repository failing does not stop the others; its error is in the bundle. A run
// that is stopped writes what it has done until then.
func (p *Pipeline) Run(ctx context.Context, dir string) (bundle.Bundle, error) {
	started := time.Now().UTC()
	work, err := os.MkdirTemp("", "mendwire-")
	if err != nil {
		return bundle.Bundle{}, err
	}
	// This comes last, because it can take longer than GitHub waits for a run that
	// it stops.
	defer p.remove(work)
	p.Scanner.Prepare(ctx, filepath.Join(work, "scanner"))

	visits := make([]*visit, len(p.Config.Repositories))
	for i, repository := range p.Config.Repositories {
		visits[i] = &visit{pipeline: p, repository: repository, dir: filepath.Join(work, strconv.Itoa(i)), bundleDir: dir}
	}
	result := bundle.Bundle{StartedAt: started, Repositories: make([]bundle.Repository, len(visits))}
	finish := func(i int, stopped bool) { result.Repositories[i] = visits[i].finish(stopped) }
	if p.Planner != nil && p.Triager != nil {
		result.Plan = p.planned(ctx, visits, finish)
	} else {
		_ = parallel.Run(ctx, len(visits), p.Config.Limits.Parallel, func(ctx context.Context, i int) error {
			_ = visits[i].do(func() error { return visits[i].all(ctx) })
			finish(i, ctx.Err() != nil)
			return nil // failures are recorded per repository
		})
	}
	result.FinishedAt, result.Held = time.Now().UTC(), p.Steer.Held()
	if p.Agent != nil { // everything that asks a model shares its purse
		result.Jobs = p.Agent.Purse.Jobs()
	}
	err = errors.Join(ctx.Err(), bundle.Write(dir, result))
	if err == nil { // nobody may publish the results of a run that was stopped
		for _, visit := range visits {
			if visit.worker != nil {
				p.Memory.finished(visit.repository.Name)
			}
		}
	}
	return result, errors.Join(err, p.Memory.Save())
}

// save writes the memory while the run goes on, in case nobody lets it end. A
// problem shows at the end, when it is saved for the last time.
func (p *Pipeline) save() { _ = p.Memory.Save() }

// survive turns a crash into an error. The files of a project can hold anything,
// and one of them must not cost the other projects their results.
func (p *Pipeline) survive(name string, work func() error) (err error) {
	defer func() {
		if value := recover(); value != nil {
			crash := parallel.NewCrash(value)
			p.Log.Error("Mendwire crashed, so please report this", "repository", name, "error", crash.Value, "stack", crash.Stack)
			err = fmt.Errorf("a crash of Mendwire: %v", crash.Value)
		}
	}()
	return work()
}

// remove also deletes read-only folders, such as Go's module cache.
func (p *Pipeline) remove(dir string) {
	_ = filepath.WalkDir(dir, func(path string, entry os.DirEntry, err error) error {
		if err == nil && entry.IsDir() {
			_ = os.Chmod(path, 0o700) //nolint:gosec // folders need the execute bit
		}
		return nil
	})
	if err := os.RemoveAll(dir); err != nil {
		p.Log.Warn("could not delete a checkout", "error", err)
	}
}

// Exploration adds to a request what the configuration leaves out and accepts.
func Exploration(cfg config.Config, repository config.Repository, request triage.ExploreRequest) triage.ExploreRequest {
	accepted, excluded := cfg.IgnoredIn(repository.Name), cfg.Reading(repository).Exclude
	request.Skip = func(file string) bool { return scanner.LeavesOut(file) || glob.MatchAny(excluded, file) }
	request.Accepted = func(place model.Weakness) bool {
		return slices.ContainsFunc(accepted, func(entry config.Ignore) bool { return entry.Covers(place, time.Now()) })
	}
	return request
}

// Urgent counts the findings of a repository that need action.
func Urgent(cfg config.Config, found bundle.Repository) int {
	return len(urgent(cfg, found, cfg.IgnoreUnfixed))
}

// urgent returns the findings that need action. The agent's answers can add
// some, if the configuration lets them.
func urgent(cfg config.Config, found bundle.Repository, ignoreUnfixed bool) []model.Finding {
	var answers []triage.Answer
	if cfg.Triage.Mode.Leads() {
		answers = found.Triage.Answers
	}
	return triage.Urgent(found.Scan, answers, cfg.Threshold(), ignoreUnfixed)
}

// inProtectedFile reports whether only a person can update the component. The
// publisher refuses a change to such a file, and the whole update with it.
func inProtectedFile(finding model.Finding) bool {
	return len(bundle.Protected([]string{finding.Component.Path})) > 0
}

// weaknesses looks for problems in the project's own files. It also returns those
// that hold a secret, which the agent must not see, even when the configuration
// leaves them out. A person can accept one, and that opens the file. If nobody
// could look for secrets, waits says why the agent must not start.
func (p *Pipeline) weaknesses(ctx context.Context, repository config.Repository, dir string) (found scanner.Weaknesses, closed []string, waits error) {
	found = p.Scanner.Weaknesses(ctx, dir, p.Config.Reading(repository).Exclude)
	found.Accept(p.Config.IgnoredIn(repository.Name), time.Now())
	closed = found.Secrets()
	found.Exclude(p.Config.Reading(repository).Exclude)
	if p.Config.Scanners.Gitleaks && !slices.Contains(found.Checked, scanner.Gitleaks) {
		waits = errors.New("the agent did not start, because nothing could check for secrets that it must not see")
	}
	return found, closed, waits
}

// Look checks some repositories and asks the agent about the findings that a
// person's report covers. It changes nothing. When it is stopped, it returns
// what it has done until then, because the answers are paid for.
func (p *Pipeline) Look(ctx context.Context, repositories []config.Repository, text string, covers func(model.Finding) bool) ([]bundle.Repository, error) {
	work, err := os.MkdirTemp("", "mendwire-")
	if err != nil {
		return nil, err
	}
	defer p.remove(work)
	p.Scanner.Prepare(ctx, filepath.Join(work, "scanner"))
	results := make([]bundle.Repository, 0, len(repositories))
	for i, repository := range repositories {
		visit := &visit{pipeline: p, repository: repository, dir: filepath.Join(work, strconv.Itoa(i))}
		_ = visit.do(func() error { return visit.look(ctx, text, covers) })
		results = append(results, visit.finish(ctx.Err() != nil))
	}
	return results, errors.Join(ctx.Err(), p.Memory.Save())
}

// question asks about everything that a scan of the checkout in dir found.
func (p *Pipeline) question(repository config.Repository, dir string, found scan.Result, closed []string) triage.Request {
	return triage.Request{
		Repository: repository.Name, Dir: dir, Findings: found.Findings,
		Notes: repository.Facts, Organization: p.Config.Organization.Facts, Regions: triage.RegionsOf(p.Config, repository),
		Accepted: found.Ignored, Corrections: p.Corrections, Closed: closed,
	}
}

type checker func(ctx context.Context, dir string) (scan.Result, error)

// checker returns how to scan a repository, with the settings that apply to it
// and what Trivy reported about it.
func (p *Pipeline) checker(repository config.Repository, trivy *source.Trivy) checker {
	engine := *p.Engine
	if trivy != nil {
		engine.Reports = append(slices.Clone(engine.Reports), trivy)
	}
	engine.Ignore = p.Config.IgnoredIn(repository.Name)
	reading := p.Config.Reading(repository)
	return func(ctx context.Context, dir string) (scan.Result, error) {
		found, err := inventory.Project(dir, reading)
		if err != nil {
			return scan.Result{}, err
		}
		return engine.Scan(ctx, found), nil
	}
}

// token returns what opens a repository for reading.
func (p *Pipeline) token(ctx context.Context, repository string) (string, error) {
	if p.ReadToken == nil {
		return "", nil
	}
	owner, _, _ := strings.Cut(repository, "/")
	return p.ReadToken(ctx, owner)
}

// checkout clones a repository and scans it. None of the project's own code has
// run then. It also returns how to scan the checkout again after a change.
func (p *Pipeline) checkout(ctx context.Context, repository config.Repository, dir string) (*gitx.Repo, bundle.Repository, checker, error) {
	found := bundle.Repository{Name: repository.Name}
	token, err := p.token(ctx, repository.Name)
	if err != nil {
		return nil, found, nil, err
	}
	repo, err := gitx.Clone(ctx, p.Runner, p.CloneURL(repository.Name), repository.Branch, token, dir)
	if err != nil {
		return nil, found, nil, err
	}
	if found.Commit, err = repo.Head(ctx); err != nil {
		return nil, found, nil, err
	}
	trivy, trivyErr := p.Scanner.Vulnerabilities(ctx, dir, p.Config.Reading(repository).Exclude)
	if found.Scan, err = p.checker(repository, trivy)(ctx, dir); err != nil {
		return nil, found, nil, err
	}
	if trivyErr != nil { // without its answer, finding nothing would mean little
		found.Scan.Problems = append(found.Scan.Problems, trivyErr.Error())
	}
	if trivy != nil {
		trivy = trivy.After(found.Scan.Found)
	}
	return repo, found, p.checker(repository, trivy), nil
}
