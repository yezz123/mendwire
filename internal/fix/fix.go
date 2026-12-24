// Package fix updates vulnerable dependencies and runtimes with the project's
// own package manager, and checks the result by scanning again.
package fix

import (
	"context"
	"errors"
	"fmt"
	"path"
	"strings"

	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/redact"
	"github.com/yezz123/mendwire/internal/scan"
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
)

// StatusWorkaround means that the code avoids the vulnerability for now. The scan
// still reports it.
const StatusWorkaround Status = "temporary workaround"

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
	// Files has the effect on each file of the plan.
	Files    map[string]Effect `json:"files,omitempty"`
	Commands []string          `json:"commands,omitempty"`
	// Detail says what went wrong. An update can work and still have one, when
	// a command after it failed.
	Detail string `json:"detail,omitempty"`
}

// Version describes the versions an update brings, for people to read.
func (o Outcome) Version(plan Plan) string {
	if len(o.Installed) == 0 {
		return strings.Join(plan.Wanted(), ", ")
	}
	return strings.Join(o.Installed, ", ")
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
	restore := wanted.keep(manager.leaves)
	var ran []string
	var problems []error
	for _, args := range commands {
		command := execx.Command{Dir: wanted.folder(), Name: manager.program, Args: args}
		if manager.env != nil {
			command.Env = manager.env(args)
		}
		line := command.String()
		if folder := path.Dir(wanted.file); folder != "." {
			line = folder + "$ " + line
		}
		ran = append(ran, line)
		if output, err := f.Runner.Run(ctx, command); err != nil {
			output = redact.Text(output) // before cutting, which could split a key
			problems = append(problems, fmt.Errorf("%s: %w\n%s", line, err, tail(output, 30)))
		}
	}
	return ran, errors.Join(append(problems, restore())...)
}

// tail keeps the last lines of a tool's output.
func tail(output string, lines int) string {
	all := strings.Split(strings.TrimSpace(output), "\n")
	return strings.Join(all[max(0, len(all)-lines):], "\n")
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

// Sync brings the plan's lockfiles in line with their manifests after someone
// edited these.
func (f *Fixer) Sync(ctx context.Context, dir string, plan Plan) error {
	for _, target := range plan.Targets {
		manager, _ := toolFor(target.Path)
		if err := f.sync(ctx, manager, request{root: dir, file: target.Path, name: plan.Name}); err != nil {
			return err
		}
	}
	return nil
}

// sync ends with the first step that works.
func (f *Fixer) sync(ctx context.Context, manager tool, wanted request) error {
	var problems []error
	for _, next := range manager.sync {
		_, err := f.run(ctx, manager, next, wanted)
		if err == nil {
			return nil
		}
		problems = append(problems, err)
	}
	return errors.Join(problems...)
}
