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
	// Detail explains anything short of a complete fix.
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
		ran, err := f.update(ctx, dir, plan, target)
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
	if outcome.Status != StatusFixed && len(details) > 0 {
		outcome.Detail = strings.Join(details, "\n")
	}
	return outcome, err
}

// update changes one file and reports the commands it ran.
func (f *Fixer) update(ctx context.Context, dir string, plan Plan, target Target) ([]string, error) {
	manager, known := toolFor(target.Path)
	if !known {
		if !editable(target.Path) {
			return nil, fmt.Errorf("%s: %w: Mendwire cannot update this file", target.Path, errUnsupported)
		}
		return nil, f.edit(ctx, dir, target)
	}
	if !f.Runner.Available(manager.program) {
		return nil, fmt.Errorf("%s: %w: %s is not installed", target.Path, errUnsupported, manager.program)
	}

	wanted := request{root: dir, file: target.Path, name: plan.Name, to: target.To}
	for _, place := range target.Places {
		wanted.from = append(wanted.from, place.Version)
	}
	var ran []string
	var last error
	for _, args := range manager.update(wanted) {
		line, err := f.run(ctx, manager, wanted, args)
		ran, last = append(ran, line), err
		if err != nil {
			continue
		}
		left, err := f.remaining(ctx, dir, plan, target.Path)
		if err != nil {
			return ran, err
		}
		if len(left) == 0 {
			break
		}
	}
	if last == nil && path.Base(target.Path) == "go.mod" {
		line, err := f.run(ctx, manager, wanted, manager.sync[0])
		ran, last = append(ran, line), err
	}
	return ran, last
}

// run gives a package manager one command. It returns the command as text, and
// what the package manager says when it fails.
func (f *Fixer) run(ctx context.Context, manager tool, wanted request, args []string) (string, error) {
	command := execx.Command{Dir: wanted.folder(), Name: manager.program, Args: args, Env: manager.env}
	line := command.String()
	if folder := path.Dir(wanted.file); folder != "." {
		line = folder + "$ " + line
	}
	output, err := f.Runner.Run(ctx, command)
	if err != nil {
		return line, fmt.Errorf("%s: %w\n%s", line, err, tail(output, 30))
	}
	return line, nil
}

func (f *Fixer) remaining(ctx context.Context, dir string, plan Plan, file string) ([]model.Finding, error) {
	result, err := f.scan(ctx, dir)
	if err != nil {
		return nil, err
	}
	var left []model.Finding
	for _, finding := range stillThere(plan, result) {
		if finding.Component.Path == file {
			left = append(left, finding)
		}
	}
	return left, nil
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
		for _, args := range manager.sync {
			if _, err := f.run(ctx, manager, request{root: dir, file: target.Path, name: plan.Name}, args); err != nil {
				return err
			}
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
	for _, target := range plan.Targets {
		if !slices.Contains(after.Files, target.Path) {
			return Outcome{}, fmt.Errorf("%s is gone after the update", target.Path)
		}
	}
	outcome := Outcome{Remaining: stillThere(plan, after), Installed: installed(plan, before, after)}
	left := map[string]bool{}
	for _, finding := range outcome.Remaining {
		left[identity(finding)+finding.Component.Version] = true
	}
	for _, finding := range plan.Findings {
		if !left[identity(finding)+finding.Component.Version] {
			outcome.Resolved = append(outcome.Resolved, finding)
		}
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
		outcome.Detail = "still vulnerable: " + versions(outcome.Remaining)
	}
	return outcome, nil
}

// versions lists what is installed where, such as "1.0 in uv.lock".
func versions(findings []model.Finding) string {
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

// installed lists the versions that are new after the update, or all of them
// when the update only removed some.
func installed(plan Plan, before, after scan.Result) []string {
	versions := func(result scan.Result) []string {
		var all []string
		for _, component := range result.Found {
			if component.Name == plan.Name && component.Ecosystem == plan.Ecosystem &&
				slices.ContainsFunc(plan.Targets, func(target Target) bool { return target.Path == component.Path }) {
				all = append(all, component.Version)
			}
		}
		slices.SortFunc(all, version.Compare)
		return slices.Compact(all)
	}
	old, all := versions(before), versions(after)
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
