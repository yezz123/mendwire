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

	result := bundle.Bundle{StartedAt: started, Repositories: make([]bundle.Repository, len(p.Config.Repositories))}
	_ = parallel.Run(ctx, len(p.Config.Repositories), p.Config.Limits.Parallel, func(ctx context.Context, i int) error {
		repository, checkout := p.Config.Repositories[i], filepath.Join(work, strconv.Itoa(i))
		result.Repositories[i] = p.handle(ctx, repository.Name, checkout, func() (bundle.Repository, error) {
			return p.repository(ctx, repository, checkout, dir)
		})
		return nil // failures are recorded per repository
	})
	result.FinishedAt = time.Now().UTC()
	if p.Agent != nil { // everything that asks a model shares its purse
		result.Jobs = p.Agent.Purse.Jobs()
	}
	return result, errors.Join(ctx.Err(), bundle.Write(dir, result), p.Memory.Save())
}

// handle does the work on one repository and deletes its checkout.
func (p *Pipeline) handle(ctx context.Context, name, checkout string, work func() (bundle.Repository, error)) bundle.Repository {
	started := time.Now()
	found, err := p.survive(name, work)
	if ctx.Err() != nil {
		err = errors.New("the run was stopped before this repository was finished")
	} else {
		p.remove(checkout) // all of them together can fill the disk
	}
	if err != nil {
		found.Error = err.Error()
	}
	found.Name, found.Seconds = name, time.Since(started).Seconds()
	p.Log.Info("checked", "repository", name, "findings", len(found.Scan.Findings),
		"updates", len(found.Fixes), "seconds", int(found.Seconds), "error", found.Error)
	if p.Checked != nil {
		p.Checked(found)
	}
	return found
}

// survive turns a crash into an error. The files of a project can hold anything,
// and one of them must not cost the other projects their results.
func (p *Pipeline) survive(name string, work func() (bundle.Repository, error)) (found bundle.Repository, err error) {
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

func (p *Pipeline) repository(ctx context.Context, repository config.Repository, dir, bundleDir string) (bundle.Repository, error) {
	repo, found, check, err := p.checkout(ctx, repository, dir)
	if err != nil {
		return found, err
	}
	weaknesses, closed, waits := p.weaknesses(ctx, repository, dir)
	found.Weaknesses = weaknesses
	if found.Workflows, err = p.workflows(ctx, repository, repo, weaknesses); err != nil {
		return found, err
	}
	if found.Secrets, err = p.secrets(ctx, repository, repo); err != nil {
		return found, err
	}
	p.addOldSecrets(ctx, repository, &found, dir+"-history")
	if p.Triager != nil && waits != nil {
		found.Triage.Problems = append(found.Triage.Problems, waits.Error())
	} else if p.Triager != nil && found.Scan.Complete() {
		found.Triage, err = p.Triager.Run(ctx, p.question(repository, dir, found.Scan, closed))
		if err != nil { // the findings are still good without answers
			found.Triage.Problems = append(found.Triage.Problems, err.Error())
		}
	}
	if p.Judge != nil && waits == nil {
		if found.Judged, err = p.Judge.Run(ctx, triage.CodeRequest{
			Repository: repository.Name, Dir: dir, Found: weaknesses.InCode(), Closed: closed,
			Notes: repository.Facts, Organization: p.Config.Organization.Facts,
		}); err != nil {
			found.Judged.Problems = append(found.Judged.Problems, err.Error())
		}
	}
	if p.Explorer != nil {
		p.explore(ctx, repository, dir, closed, waits, &found)
	}
	if p.Config.Mode == config.ModeReport {
		return found, nil
	}
	if !found.Scan.Complete() {
		return found, fmt.Errorf("the scan is incomplete, so no updates were made: %s", strings.Join(found.Scan.Problems, "; "))
	}

	plans := fix.Plans(slices.DeleteFunc(urgent(p.Config, found, true), inProtectedFile))
	worker := &worker{
		pipeline: p, repository: repository, repo: repo, before: found.Scan, bundleDir: bundleDir, closed: closed, agentWaits: waits != nil,
		fixer:  &fix.Fixer{Runner: p.Runner, Images: p.Images, Scan: check},
		places: p.Config.Limits.PullRequests,
	}
	found.Fixes, found.Postponed, err = worker.updates(ctx, plans)
	if err != nil {
		return found, err
	}
	made, err := worker.workarounds(ctx, found)
	found.Fixes = append(found.Fixes, made...)
	if err != nil {
		return found, err
	}
	found.CodeRepairs, err = worker.repairCode(ctx, found)
	return found, err
}

// explore looks for missing access checks, and adds the ones that two agents agree on
// to the problems in the project's own files. When something was not looked at, the check
// does not count as done, or a mistake from an earlier run would seem to be solved.
func (p *Pipeline) explore(ctx context.Context, repository config.Repository, dir string, closed []string, waits error, found *bundle.Repository) {
	found.Access = &triage.Explored{Unread: []string{"."}}
	if waits != nil { // the problems name the reason
		return
	}
	explored, err := p.Explorer.Run(ctx, Exploration(p.Config, repository, triage.ExploreRequest{
		Repository: repository.Name, Dir: dir, Closed: closed, Notes: repository.Facts, Organization: p.Config.Organization.Facts,
	}))
	if err != nil {
		explored.Problems = append(explored.Problems, err.Error())
	}
	found.Access = &explored
	found.Weaknesses.Found = append(slices.Clone(found.Weaknesses.Found), explored.Mistakes()...)
	slices.SortStableFunc(found.Weaknesses.Found, model.CompareWeaknesses)
	if err == nil && explored.Complete() {
		found.Weaknesses.Checked = append(slices.Clone(found.Weaknesses.Checked), scanner.Access)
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
		checkout := filepath.Join(work, strconv.Itoa(i))
		results = append(results, p.handle(ctx, repository.Name, checkout, func() (bundle.Repository, error) {
			return p.look(ctx, repository, checkout, text, covers)
		}))
	}
	return results, errors.Join(ctx.Err(), p.Memory.Save())
}

func (p *Pipeline) look(ctx context.Context, repository config.Repository, dir, text string, covers func(model.Finding) bool) (bundle.Repository, error) {
	_, found, _, err := p.checkout(ctx, repository, dir)
	if err != nil {
		return found, err
	}
	_, closed, err := p.weaknesses(ctx, repository, dir)
	if err != nil {
		return found, err
	}
	request := p.question(repository, dir, found.Scan, closed)
	request.Findings = slices.DeleteFunc(slices.Clone(request.Findings), func(finding model.Finding) bool { return !covers(finding) })
	request.Asked, request.Report = true, text
	found.Triage, err = p.Triager.Run(ctx, request)
	return found, err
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
