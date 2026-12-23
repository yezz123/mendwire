package fix

import (
	"context"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/scan"
	"github.com/yezz123/mendwire/internal/version"
)

// Status is the result of an update.
type Status string

// Statuses, from best to worst.
const (
	StatusFixed       Status = "fixed"       // the scan no longer reports the findings
	StatusPartial     Status = "partial"     // some findings are left
	StatusFailed      Status = "failed"      // nothing changed for the better
	StatusUnsupported Status = "unsupported" // no known way to update the file
	StatusUnknown     Status = "unknown"     // the result could not be checked
	// StatusWorkaround means that the code avoids the vulnerability for now. The
	// scan still reports it.
	StatusWorkaround Status = "temporary workaround"
)

// Outcome describes what an update achieved.
type Outcome struct {
	Status    Status          `json:"status"`
	Resolved  []model.Finding `json:"resolved,omitempty"`
	Remaining []model.Finding `json:"remaining,omitempty"`
	// Introduced lists findings the project did not have before.
	Introduced []model.Finding `json:"introduced,omitempty"`
	// Installed lists the versions the update brought in. A package manager may
	// pick a newer one than the plan asks for.
	Installed []string `json:"installed,omitempty"`
	Commands  []string `json:"commands,omitempty"`
	// Detail says what went wrong. An update can work and still have one, when
	// a command after it failed.
	Detail string `json:"detail,omitempty"`
}

// errUnsupported marks updates that Mendwire has no way to make.
var errUnsupported = errors.New("unsupported")

// Fixer applies plans to a project on disk.
type Fixer struct {
	Runner execx.Runner
	Images Images
	// Scan checks the project again.
	Scan func(ctx context.Context, dir string) (scan.Result, error)
}

// Apply updates the project in dir and scans it again. An error means the
// outcome is unknown; an update that did not work is an Outcome.
func (f *Fixer) Apply(ctx context.Context, dir string, plan Plan, before scan.Result) (Outcome, error) {
	var commands, details []string
	unsupported := 0
	for _, target := range plan.Targets {
		ran, err := f.update(ctx, dir, plan, target.Path, before)
		commands = append(commands, ran...)
		if err := ctx.Err(); err != nil {
			return Outcome{}, err
		}
		if err != nil {
			details = append(details, err.Error())
		}
		if errors.Is(err, errUnsupported) {
			unsupported++
		}
	}
	if unsupported == len(plan.Targets) {
		return Outcome{Status: StatusUnsupported, Remaining: plan.Findings, Detail: strings.Join(details, "\n")}, nil
	}
	outcome, err := f.Verify(ctx, dir, plan, before)
	outcome.Commands = commands
	if len(details) > 0 {
		outcome.Detail = strings.Join(details, "\n")
	}
	return outcome, err
}

// update changes one file and reports the commands it ran. It starts from the
// last scan of the project.
func (f *Fixer) update(ctx context.Context, dir string, plan Plan, file string, now scan.Result) ([]string, error) {
	manager, known := toolFor(file)
	switch {
	case !known && !editable(file):
		return nil, fmt.Errorf("%s: %w: Mendwire cannot update this file", file, errUnsupported)
	case !known:
		return nil, f.edit(ctx, newRequest(dir, plan, file, now))
	case !f.Runner.Available(manager.program):
		return nil, fmt.Errorf("%s: %w: %s is not installed", file, errUnsupported, manager.program)
	}

	var ran []string
	var problem error
	wanted := newRequest(dir, plan, file, now)
	for i, attempt := range manager.attempts {
		if i > 0 {
			now, err := f.scan(ctx, dir)
			if err != nil {
				return ran, err
			}
			wanted = newRequest(dir, plan, file, now)
		}
		if len(wanted.changes) == 0 {
			problem = nil // whatever failed was not needed
			break
		}
		lines, err := f.run(ctx, manager, attempt, wanted)
		ran = append(ran, lines...)
		if len(lines) > 0 || problem == nil { // without commands, what failed before still counts
			problem = err
		}
	}
	if problem == nil && manager.finish != nil {
		lines, err := f.run(ctx, manager, manager.finish, wanted)
		ran, problem = append(ran, lines...), err
	}
	return ran, problem
}

// run lets a package manager do one step. It returns the commands as text, and
// what the package manager says when some of them fail.
func (f *Fixer) run(ctx context.Context, manager tool, next step, wanted request) ([]string, error) {
	commands, err := next(wanted)
	if err != nil {
		return nil, err
	}
	var ran []string
	var problems []error
	for _, args := range commands {
		command := execx.Command{Dir: wanted.folder(), Name: manager.program, Args: args, Env: manager.env}
		line := command.String()
		if folder := path.Dir(wanted.file); folder != "." {
			line = folder + "$ " + line
		}
		ran = append(ran, line)
		if output, err := f.Runner.Run(ctx, command); err != nil {
			problems = append(problems, fmt.Errorf("%s: %w\n%s", line, err, tail(output, 30)))
		}
	}
	return ran, errors.Join(problems...)
}

// scan refuses incomplete results, which would make a failed update look like
// a fix.
func (f *Fixer) scan(ctx context.Context, dir string) (scan.Result, error) {
	result, err := f.Scan(ctx, dir)
	if err == nil && !result.Complete() {
		err = fmt.Errorf("the scan after the update is incomplete: %s", strings.Join(result.Problems, "; "))
	}
	return result, err
}

// Sync rewrites the plan's lockfiles after their manifests were edited.
func (f *Fixer) Sync(ctx context.Context, dir string, plan Plan) error {
	for _, target := range plan.Targets {
		manager, known := toolFor(target.Path)
		if !known {
			continue
		}
		wanted := request{root: dir, file: target.Path, name: plan.Name}
		if _, err := f.run(ctx, manager, manager.sync, wanted); err != nil {
			return err
		}
	}
	return nil
}

// Verify scans the project and compares the result with the one from before
// the update.
func (f *Fixer) Verify(ctx context.Context, dir string, plan Plan, before scan.Result) (Outcome, error) {
	after, err := f.scan(ctx, dir)
	if err != nil {
		return Outcome{}, err
	}
	var files []string
	for _, target := range plan.Targets {
		if !slices.Contains(after.Files, target.Path) {
			return Outcome{}, fmt.Errorf("%s is gone after the update", target.Path)
		}
		files = append(files, target.Path)
	}
	outcome := Outcome{
		Resolved: resolved(plan, before, after), Remaining: stillThere(plan, after),
		Installed: newVersions(plan, before, after, files...),
	}
	existing := map[string]bool{}
	for _, finding := range before.Findings {
		existing[identity(finding)] = true
	}
	for _, finding := range after.Findings {
		if !existing[identity(finding)] {
			outcome.Introduced = append(outcome.Introduced, finding)
		}
	}
	switch {
	case len(outcome.Remaining) == 0:
		outcome.Status = StatusFixed
	case len(outcome.Resolved) > 0 && len(outcome.Remaining) < len(plan.Findings):
		outcome.Status = StatusPartial
	default:
		outcome.Status = StatusFailed
	}
	if len(outcome.Remaining) > 0 {
		outcome.Detail = "still vulnerable: " + locations(outcome.Remaining)
	}
	return outcome, nil
}

// locations lists what is installed where, such as "1.0 in uv.lock".
func locations(findings []model.Finding) string {
	var all []string
	for _, finding := range findings {
		all = append(all, finding.Component.Version+" in "+finding.Component.Path)
	}
	slices.Sort(all)
	return strings.Join(slices.Compact(all), ", ")
}

// stillThere returns the plan's findings that a later scan still reports, at
// any version.
func stillThere(plan Plan, after scan.Result) []model.Finding {
	wanted := map[string]bool{}
	for _, finding := range plan.Findings {
		wanted[identity(finding)] = true
	}
	var left []model.Finding
	for _, finding := range after.Findings {
		if wanted[identity(finding)] {
			left = append(left, finding)
		}
	}
	return left
}

// identity names a finding independently of the installed version.
func identity(finding model.Finding) string {
	component := finding.Component
	return strings.Join([]string{component.Ecosystem, component.Name, component.Path, finding.Advisory.ID}, "\x00")
}

// tail keeps the last lines of a tool's output.
func tail(output string, lines int) string {
	all := strings.Split(strings.TrimSpace(output), "\n")
	return strings.Join(all[max(0, len(all)-lines):], "\n")
}

// resolved returns the plan's findings that are gone. One is still there when
// the version that took the place of the old one has the vulnerability too.
func resolved(plan Plan, before, after scan.Result) []model.Finding {
	at := func(finding model.Finding, version string) string { return identity(finding) + "\x00" + version }
	left := map[string]bool{}
	for _, finding := range stillThere(plan, after) {
		left[at(finding, finding.Component.Version)] = true
	}
	var gone []model.Finding
	for _, finding := range plan.Findings {
		old := finding.Component
		next := successor(old.Version, newVersions(plan, before, after, old.Path))
		if !left[at(finding, old.Version)] && !left[at(finding, next)] {
			gone = append(gone, finding)
		}
	}
	return gone
}

// successor returns the version that took the place of an old one: the next
// higher one, or the highest if all are lower.
func successor(old string, installed []string) string {
	for _, value := range installed { // the lowest first
		if version.Compare(value, old) > 0 {
			return value
		}
	}
	if len(installed) == 0 {
		return ""
	}
	return installed[len(installed)-1]
}

// newVersions lists the versions that an update brought, or all of them when it
// only removed some.
func newVersions(plan Plan, before, after scan.Result, files ...string) []string {
	old, all := plan.inUse(before, files...), plan.inUse(after, files...)
	added := slices.DeleteFunc(slices.Clone(all), func(value string) bool { return slices.Contains(old, value) })
	if len(added) == 0 {
		return all
	}
	return added
}

// Version describes the versions an update brings, for people to read.
func (o Outcome) Version(plan Plan) string {
	if len(o.Installed) == 0 {
		return plan.To()
	}
	return strings.Join(o.Installed, ", ")
}
