// Package bundle stores the results of a run on disk. The run job, which
// executes project code, writes a bundle; the publish job, which holds the
// write token, reads it. The bundle is the only thing that passes between them,
// so the reader checks everything in it.
package bundle

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/yezz123/mendwire/internal/ci"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/fix"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/plan"
	"github.com/yezz123/mendwire/internal/scan"
	"github.com/yezz123/mendwire/internal/scanner"
	"github.com/yezz123/mendwire/internal/spend"
	"github.com/yezz123/mendwire/internal/steer"
	"github.com/yezz123/mendwire/internal/triage"
)

const (
	formatVersion = 1
	resultFile    = "result.json"
	maxResultSize = 256 << 20
	maxPatchSize  = 32 << 20
	maxJobs       = 100_000 // far more than a run can pay for
)

// Bundle is the outcome of one run.
type Bundle struct {
	Version    int       `json:"version"`
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`
	// Issue is the number of the issue that asked for these results. It is 0 for
	// those of a whole run.
	Issue        int          `json:"issue,omitempty"`
	Repositories []Repository `json:"repositories"`
	// Plan says in which order a lead agent let the run work. It is nil without one.
	Plan *plan.Record `json:"plan,omitempty"`
	// Held lists the jobs of agents that a person stopped, or that got no yes.
	Held []steer.Held `json:"held,omitempty"`
	// Jobs lists what each job of a model cost.
	Jobs []spend.Job `json:"jobs,omitempty"`
}

// CostUSD is what the agent cost in the whole run. The jobs also have what was
// spent on a repository whose results got lost.
func (b Bundle) CostUSD() float64 { return max(b.shown(), spend.Sum(b.Jobs)) }

// shown is what the results of the repositories say about the cost.
func (b Bundle) shown() float64 {
	sum := 0.0
	for _, repository := range b.Repositories {
		sum += max(0, repository.Triage.CostUSD) + max(0, repository.Judged.CostUSD) + CostOf(repository.Fixes)
		if repository.Access != nil {
			sum += max(0, repository.Access.CostUSD)
		}
		for _, repair := range repository.CodeRepairs {
			if repair.Agent != nil {
				sum += max(0, repair.Agent.CostUSD)
			}
		}
	}
	if b.Plan != nil {
		sum += max(0, b.Plan.CostUSD)
	}
	return sum
}

// CostOf is what the agent cost in some updates.
func CostOf(fixes []Fix) float64 {
	sum := 0.0
	for _, item := range fixes {
		if item.Agent != nil {
			sum += max(0, item.Agent.CostUSD)
		}
	}
	return sum
}

// Spent says what the run cost and what came out of that.
func (b Bundle) Spent() spend.Report {
	made := spend.Report{At: b.StartedAt, USD: b.CostUSD(), Jobs: b.Jobs}
	began := b.StartedAt.Truncate(time.Second) // as in the answers
	for _, repository := range b.Repositories {
		for _, answer := range repository.Triage.Answers {
			if !answer.Asked.Before(began) { // it is not from an earlier run
				made.Answers++
			}
		}
		judgements := repository.Judged.Judgements
		if repository.Access != nil {
			judgements = slices.Concat(judgements, repository.Access.Judgements)
		}
		for _, judgement := range judgements {
			if !judgement.Asked.Before(began) {
				made.Answers++
			}
		}
		for _, item := range repository.Fixes {
			switch {
			case item.Agent == nil:
			case item.Review != nil && item.Review.Problem == "", item.Agent.Changed && item.Patch != "":
				made.Repairs++
			default:
				made.LostRepairs++
				made.LostUSD += max(0, item.Agent.CostUSD)
			}
		}
	}
	return made
}

// Repository is the outcome for one project.
type Repository struct {
	Name   string `json:"name"`
	Commit string `json:"commit,omitempty"`
	// Error says why the project could not be checked, or why it got no updates.
	Error  string        `json:"error,omitempty"`
	Scan   scan.Result   `json:"scan"`
	Triage triage.Result `json:"triage,omitzero"`
	// Weaknesses are in the project's own files.
	Weaknesses scanner.Weaknesses `json:"weaknesses,omitzero"`
	// Judged is what the agent says about mistakes in the code.
	Judged triage.Judged `json:"judged,omitzero"`
	// Access is about missing access checks, which only agents look for. It is nil when
	// nobody asked them to. What they are sure of is also in Weaknesses.
	Access    *triage.Explored `json:"access,omitempty"`
	Workflows Workflows        `json:"workflows,omitzero"`
	Secrets   Secrets          `json:"secrets,omitzero"`
	Fixes     []Fix            `json:"fixes,omitempty"`
	// CodeRepairs are about the mistakes in the code that Judged calls real.
	CodeRepairs []CodeRepair `json:"code_repairs,omitempty"`
	// Postponed counts updates left for the next run by the configured limit.
	Postponed int     `json:"postponed,omitempty"`
	Seconds   float64 `json:"seconds"`
}

// Complete reports whether the run read everything that the project uses. It can
// still be unknown how attackers use that, as Scan.Undecided says.
func (r Repository) Complete() bool { return r.Error == "" && r.Scan.Complete() }

// Fix is one attempted update.
type Fix struct {
	Plan    fix.Plan    `json:"plan"`
	Outcome fix.Outcome `json:"outcome"`
	Tests   Tests       `json:"tests"`
	Agent   *Agent      `json:"agent,omitempty"`
	// Skipped says why the update was not attempted, for example because a pull
	// request for it is open already.
	Skipped string `json:"skipped,omitempty"`
	// Patch is the file name of the change, or empty when there is nothing to
	// propose.
	Patch string `json:"patch,omitempty"`
	// Checks is set when the project's own CI has news about the open pull
	// request.
	Checks *Checks `json:"checks,omitempty"`
	// Review is set when the agent worked on what people asked for in the open pull
	// request. Tests and Agent are then about that work.
	Review *Review `json:"review,omitempty"`
}

// Reason says in one line why there is nothing to propose, or what a person has
// to look at in an update that worked.
func (f Fix) Reason() string {
	reason, _, _ := strings.Cut(f.Outcome.Detail, "\n")
	return cmp.Or(f.Skipped, reason, "the update did not resolve the vulnerabilities")
}

// Review is what came out when people asked for a change of an open pull request.
type Review struct {
	// Commit is the version that they looked at. The patch goes on top of it.
	Commit string `json:"commit"`
	// Asks has the IDs of what they wrote.
	Asks []string `json:"asks"`
	// Patch is the file name of the change, or empty when the agent only answered.
	Patch string `json:"patch,omitempty"`
	// Answer is the agent's last message.
	Answer string `json:"answer,omitempty"`
	// Problem says why the work of the agent was thrown away.
	Problem string `json:"problem,omitempty"`
}

// MaxAnswer is how many characters an answer or a problem in a Review may have.
const MaxAnswer = 4000

func (r Review) check(dir string) error {
	var problems []error
	if !commitID.MatchString(r.Commit) {
		problems = append(problems, fmt.Errorf("invalid commit %q", r.Commit))
	}
	if len(r.Asks) == 0 || len(r.Asks) > 100 {
		problems = append(problems, fmt.Errorf("an answer to %d wishes", len(r.Asks)))
	}
	if utf8.RuneCountInString(r.Answer) > MaxAnswer || utf8.RuneCountInString(r.Problem) > MaxAnswer {
		problems = append(problems, errors.New("an answer to a review is too long"))
	}
	if r.Patch != "" {
		problems = append(problems, CheckPatch(dir, r.Patch))
	}
	return errors.Join(problems...)
}

// Checks says what the project's CI found on an open pull request.
type Checks struct {
	// Commit is what the CI looked at.
	Commit string `json:"commit"`
	// Failed lists the jobs that fail because of the change. Empty means that
	// the checks pass again.
	Failed []ci.Check `json:"failed,omitempty"`
}

// Tests compares the project's tests before and after an update.
type Tests struct {
	Before TestStatus `json:"before"`
	After  TestStatus `json:"after"`
	// Output is the end of the output of a failing command.
	Output string `json:"output,omitempty"`
}

// Broken reports whether the update breaks tests that did not fail before.
func (t Tests) Broken() bool { return t.After == TestsFailed && t.Before != TestsFailed }

// TestStatus is the result of one test run.
type TestStatus string

// Test results. TestsSkipped means the project has no test command, or that
// there was nothing to test.
const (
	TestsPassed  TestStatus = "passed"
	TestsFailed  TestStatus = "failed"
	TestsSkipped TestStatus = "skipped"
)

// Agent records what the agent did.
type Agent struct {
	Model    string  `json:"model,omitempty"`
	Attempts int     `json:"attempts"`
	CostUSD  float64 `json:"cost_usd"`
	// Changed says that the patch holds work of the agent, which Summary then
	// describes. Work that was no better than the update alone is thrown away.
	Changed bool   `json:"changed,omitempty"`
	Summary string `json:"summary,omitempty"`
	// Error says why the last attempt ended early. The patch can still hold work
	// of the attempts before it.
	Error string `json:"error,omitempty"`
}

var (
	patchName = regexp.MustCompile(`^[0-9a-f]{16}\.patch$`)
	commitID  = regexp.MustCompile(`^[0-9a-f]{40,64}$`)
)

// PatchName returns the file name for the change that a plan makes.
func PatchName(repository string, update fix.Plan) string {
	name := repository + "\x00" + update.Ecosystem + "\x00" + update.Name
	if update.Workaround {
		name += "\x00" + update.Findings[0].Advisory.ID
	}
	sum := sha256.Sum256([]byte(name))
	return hex.EncodeToString(sum[:8]) + ".patch"
}

// PatchPath returns the path of a patch inside the bundle directory. It refuses
// names that Mendwire would not have chosen.
func PatchPath(dir, name string) (string, error) {
	if !patchName.MatchString(name) {
		return "", fmt.Errorf("invalid patch name %q", name)
	}
	return filepath.Join(dir, name), nil
}

// Prepare makes the folder for a bundle. It removes the description of an earlier
// one, because publish must not take that for the result of a run that stopped.
func Prepare(dir string) error {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(dir, resultFile)); !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// Write saves the bundle's description. Patches are written separately.
func Write(dir string, bundle Bundle) error {
	bundle.Version = formatVersion
	data, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, resultFile), append(data, '\n'), 0o600)
}

// Read loads a bundle and checks its structure.
func Read(dir string) (Bundle, error) {
	path := filepath.Join(dir, resultFile)
	if err := checkFile(path, maxResultSize); err != nil {
		return Bundle{}, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return Bundle{}, err
	}
	var bundle Bundle
	if err := json.Unmarshal(data, &bundle); err != nil {
		return Bundle{}, fmt.Errorf("read %s: %w", resultFile, err)
	}
	if bundle.Version != formatVersion {
		return Bundle{}, fmt.Errorf("the bundle has format %d, but this version of Mendwire reads %d", bundle.Version, formatVersion)
	}
	problems := []error{bundle.Plan.Check()}
	for _, held := range bundle.Held {
		problems = append(problems, held.Check())
	}
	if len(bundle.Jobs) > maxJobs {
		problems = append(problems, fmt.Errorf("the bundle has %d jobs, and the limit is %d", len(bundle.Jobs), maxJobs))
	}
	for _, job := range bundle.Jobs[:min(len(bundle.Jobs), maxJobs)] {
		problems = append(problems, job.Validate())
	}
	seen := map[string]bool{}
	for _, repository := range bundle.Repositories {
		name := strings.ToLower(repository.Name) // for GitHub, Acme/Web is acme/web
		if seen[name] {                          // the limits count for each entry
			problems = append(problems, fmt.Errorf("%q is in the bundle twice", repository.Name))
		}
		seen[name] = true
		problems = append(problems, repository.check(dir))
	}
	return bundle, errors.Join(problems...)
}

func (r Repository) check(dir string) error {
	var problems []error
	if !config.ValidRepository(r.Name) {
		problems = append(problems, fmt.Errorf("invalid repository name %q", r.Name))
	}
	if r.Commit != "" && !commitID.MatchString(r.Commit) {
		problems = append(problems, fmt.Errorf("invalid commit %q", r.Commit))
	}
	for _, answer := range r.Triage.Answers {
		if err := answer.Validate(); err != nil {
			problems = append(problems, fmt.Errorf("the answer about %q: %w", answer.Vulnerability, err))
		}
	}
	for _, judgement := range r.Judged.Judgements {
		if err := judgement.Validate(); err != nil {
			problems = append(problems, fmt.Errorf("the answer about %s:%d: %w", judgement.File, judgement.Line, err))
		}
	}
	for i, tool := range r.Weaknesses.Checked { // each one can get an issue
		if !slices.Contains(scanner.OwnFiles, tool) || slices.Contains(r.Weaknesses.Checked[:i], tool) {
			problems = append(problems, fmt.Errorf("unexpected tool %q", tool))
		}
	}
	for _, found := range r.Weaknesses.Found { // the commit becomes a part of a link
		if found.Commit != "" && !commitID.MatchString(found.Commit) {
			problems = append(problems, fmt.Errorf("invalid commit %q", found.Commit))
		}
	}
	for _, item := range r.Fixes {
		problems = append(problems, item.check(dir))
	}
	return errors.Join(append(problems, r.Workflows.check(), r.Secrets.check(), r.checkCode(dir), r.checkAccess())...)
}

// checkAccess makes sure that only mistakes with a proof and a second look are among the
// weaknesses, and that nothing counts as done that nobody has looked at.
func (r Repository) checkAccess() error {
	var explored triage.Explored
	if r.Access != nil {
		explored = *r.Access
	}
	var problems []error
	if err := explored.Validate(); err != nil {
		problems = append(problems, fmt.Errorf("the access checks: %w", err))
	}
	if slices.Contains(r.Weaknesses.Checked, scanner.Access) && (r.Access == nil || !explored.Complete()) {
		problems = append(problems, errors.New("the access checks count as done, but nobody has looked at everything"))
	}
	confirmed := map[model.Weakness]bool{}
	for _, mistake := range explored.Mistakes() {
		confirmed[mistake] = true
	}
	for _, found := range r.Weaknesses.Found {
		if found.Tool == scanner.Access && !confirmed[found] {
			problems = append(problems, fmt.Errorf("nobody has proved that a check is missing in %s:%d", found.File, found.Line))
		}
	}
	return errors.Join(problems...)
}

func (f Fix) check(dir string) error {
	var problems []error
	if f.Plan.Workaround && len(f.Plan.Findings) == 0 {
		problems = append(problems, errors.New("a workaround names no vulnerability"))
	}
	if f.Checks != nil && !commitID.MatchString(f.Checks.Commit) {
		problems = append(problems, fmt.Errorf("invalid commit %q", f.Checks.Commit))
	}
	if f.Patch != "" {
		problems = append(problems, CheckPatch(dir, f.Patch))
	}
	if f.Review != nil {
		problems = append(problems, f.Review.check(dir))
	}
	return errors.Join(problems...)
}

// CheckPatch says why Read would refuse a patch, and the whole bundle with it.
func CheckPatch(dir, name string) error {
	path, err := PatchPath(dir, name)
	if err != nil {
		return err
	}
	return checkFile(path, maxPatchSize)
}

// checkFile refuses links and files that are too large.
func checkFile(path string, limit int64) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", filepath.Base(path))
	}
	if info.Size() > limit {
		return fmt.Errorf("%s is larger than %d MB", filepath.Base(path), limit>>20)
	}
	return nil
}
