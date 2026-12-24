package cli

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/fix"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/registry"
	"github.com/yezz123/mendwire/internal/report"
	"github.com/yezz123/mendwire/internal/scan"
)

type fixOptions struct {
	dir        string
	configPath string
	packages   []string // empty means all
	all        bool
	dryRun     bool
}

func (a *App) fixCommand() *cobra.Command {
	var options fixOptions
	command := &cobra.Command{
		Use:   "fix [DIR]",
		Short: "Update vulnerable dependencies and runtimes in a project",
		Long: "Fix updates what `mendwire check` would fail on, using the project's own package\n" +
			"manager, and scans again to confirm the result. It only changes files. Review the\n" +
			"difference and run your tests before you commit it.\n\n" +
			"Exit codes: 0 when nothing is left to update and after a dry run, 1 when an update\n" +
			"did not work, and 2 when fix could not finish.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(command *cobra.Command, args []string) error {
			if err := a.refuseDatabase(); err != nil {
				return err
			}
			options.dir = "."
			if len(args) == 1 {
				options.dir = args[0]
			}
			return a.fix(command.Context(), options)
		},
	}
	flags := command.Flags()
	flags.StringVarP(&options.configPath, "config", "c", "", "configuration file (default: mendwire.yml in DIR)")
	flags.StringArrayVarP(&options.packages, "package", "p", nil, "only update this package or runtime (repeatable)")
	flags.BoolVar(&options.all, "all", false, "also fix vulnerabilities below the fail_on severity")
	flags.BoolVar(&options.dryRun, "dry-run", false, "list the updates without making them")
	return command
}

func (a *App) fix(ctx context.Context, options fixOptions) error {
	cfg, _, err := loadConfig(options.configPath, options.dir)
	if err != nil {
		return err
	}
	engine := a.engine(cfg)
	check := func(ctx context.Context, dir string) (scan.Result, error) {
		return checkProject(ctx, engine, dir, cfg.Reading(config.Repository{}))
	}
	now, err := check(ctx, options.dir)
	if err != nil {
		return err
	}
	if err := checkNames(options.packages, now.Found); err != nil {
		return err
	}
	plans, unsure := options.plans(cfg, now), options.unsure(now)
	if len(plans) == 0 && unsure == nil {
		_, err := fmt.Fprintln(a.Stdout, options.nothing(now))
		return err
	}
	if options.dryRun {
		for _, plan := range plans {
			a.announce(plan)
		}
		return unsure
	}

	fixer := &fix.Fixer{Runner: a.Runner, Images: registry.NewHub(a.http(), a.Endpoints.Hub), Scan: check}
	now, err = a.updateAll(ctx, fixer, options.dir, now, func(now scan.Result) []fix.Plan { return options.plans(cfg, now) })
	if err != nil {
		return err
	}
	if len(options.plans(cfg, now)) == 0 {
		return options.unsure(now)
	}
	fmt.Fprintln(a.Stdout, "Some vulnerabilities are left.")
	return cmp.Or(options.unsure(now), errFindings)
}

// updateAll gives every package one update, and returns the last scan.
//
// Every update is planned from a new scan. The version that the first scan asks
// for can be older than the one an earlier update brought along, and asking for
// it would take that update back.
func (a *App) updateAll(ctx context.Context, fixer *fix.Fixer, dir string, now scan.Result, plan func(scan.Result) []fix.Plan) (scan.Result, error) {
	tried := map[string]bool{}
	for {
		next, found := untried(plan(now), tried)
		if !found {
			return now, nil
		}
		a.announce(next)
		outcome, err := fixer.Apply(ctx, dir, next, now)
		if err != nil {
			return now, fmt.Errorf("%s: %w", next.Name, err)
		}
		a.describe(next, outcome)
		if now, err = fixer.Scan(ctx, dir); err != nil {
			return now, err
		}
	}
}

// plans returns the updates that a scan asks for.
func (o fixOptions) plans(cfg config.Config, result scan.Result) []fix.Plan {
	result = o.named(result)
	if o.all {
		return fix.Plans(result.Findings)
	}
	return fix.Plans(result.Failing(cfg.Threshold(), true))
}

// nothing says that there is no update to make, or only with --all.
func (o fixOptions) nothing(result scan.Result) string {
	o.all = true
	if others := len(o.plans(config.Config{}, result)); others > 0 {
		return fmt.Sprintf("Nothing that fails the check has an update. With --all, fix makes %s.", report.Count(others, "less urgent update"))
	}
	return "Nothing to update."
}

// unsure returns an error when a list that could ask for more updates could not
// be read.
func (o fixOptions) unsure(result scan.Result) error {
	missing := o.named(result).Unsure(true)
	if o.all || len(missing) == 0 {
		return nil
	}
	return incomplete(missing)
}

// named returns the result with only the packages that the command line names.
func (o fixOptions) named(result scan.Result) scan.Result {
	if len(o.packages) > 0 {
		result.Findings = slices.DeleteFunc(slices.Clone(result.Findings), func(finding model.Finding) bool {
			return !slices.ContainsFunc(o.packages, func(name string) bool { return model.SameName(name, finding.Component.Name) })
		})
	}
	return result
}

// untried returns the first update of a package that had no turn yet.
func untried(plans []fix.Plan, tried map[string]bool) (fix.Plan, bool) {
	for _, plan := range plans {
		if key := plan.Ecosystem + " " + plan.Name; !tried[key] {
			tried[key] = true
			return plan, true
		}
	}
	return fix.Plan{}, false
}

func (a *App) announce(plan fix.Plan) {
	var steps []string
	for _, step := range plan.Steps() {
		steps = append(steps, fmt.Sprintf("%s, needs %s or later", strings.Join(step.From, ", "), step.To))
	}
	fmt.Fprintln(a.Stdout, report.Plain(plan.Name+": "+strings.Join(steps, "; ")))
}

func (a *App) describe(plan fix.Plan, outcome fix.Outcome) {
	now := outcome.Version(plan)
	if outcome.Status == fix.StatusUnsupported {
		now = strings.Join(plan.From(), ", ")
	}
	fmt.Fprintf(a.Stdout, "  %s, now %s: %d resolved, %d left, %d new\n",
		outcome.Status, report.Plain(now), len(outcome.Resolved), len(outcome.Remaining), len(outcome.Introduced))
	if outcome.Detail != "" {
		fmt.Fprintf(a.Stdout, "  %s\n", strings.ReplaceAll(report.Printable(outcome.Detail), "\n", "\n  "))
	}
}
