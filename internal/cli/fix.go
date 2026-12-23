package cli

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/fix"
	"github.com/yezz123/mendwire/internal/inventory"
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
			"manager, and scans again to confirm the result. It changes files in DIR and nothing\n" +
			"else: review the difference and run your tests before you commit it.\n\n" +
			"Exit codes: 0 when nothing is left to update, 1 when some vulnerabilities are left,\n" +
			"and 2 when fix could not finish.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(command *cobra.Command, args []string) error {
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
		found, err := inventory.Project(dir, cfg.Reading(config.Repository{}))
		if err != nil {
			return scan.Result{}, err
		}
		result := engine.Scan(ctx, found)
		if !result.Complete() {
			return result, fmt.Errorf("the check is incomplete: %s", strings.Join(result.Problems, "; "))
		}
		return result, nil
	}
	now, err := check(ctx, options.dir)
	if err != nil {
		return err
	}
	if err := checkNames(options.packages, now.Found); err != nil {
		return err
	}
	plans := options.plans(cfg, now)
	if len(plans) == 0 {
		_, err := fmt.Fprintln(a.Stdout, "Nothing to update.")
		return err
	}
	if options.dryRun {
		for _, plan := range plans {
			a.announce(plan)
		}
		return nil
	}

	fixer := &fix.Fixer{Runner: a.Runner, Images: registry.NewHub(a.http(), a.Endpoints.Hub), Scan: check}
	// Every update is planned from a new scan. The version that the first scan asks
	// for can be older than the one an earlier update brought along, and asking for
	// it would take that update back.
	tried := map[string]bool{}
	for plan, found := untried(plans, tried); found; plan, found = untried(plans, tried) {
		a.announce(plan)
		outcome, err := fixer.Apply(ctx, options.dir, plan, now)
		if err != nil {
			return fmt.Errorf("%s: %w", plan.Name, err)
		}
		a.describe(plan, outcome)
		if now, err = check(ctx, options.dir); err != nil {
			return err
		}
		plans = options.plans(cfg, now)
	}
	if len(plans) > 0 {
		fmt.Fprintln(a.Stdout, "Some vulnerabilities are left.")
		return errFindings
	}
	return nil
}

// checkNames refuses a package that the project does not have. The name is
// probably a mistake, and "nothing found" would be a wrong answer to it.
func checkNames(names []string, components []model.Component) error {
	for _, name := range names {
		if !slices.ContainsFunc(components, func(component model.Component) bool { return sameName(name, component.Name) }) {
			return fmt.Errorf("%s is not among the packages and runtimes that were checked", name)
		}
	}
	return nil
}

// plans returns the updates that a scan asks for.
func (o fixOptions) plans(cfg config.Config, result scan.Result) []fix.Plan {
	findings := result.Findings
	if !o.all {
		findings = result.Failing(cfg.Threshold(), true)
	}
	return slices.DeleteFunc(fix.Plans(findings), func(plan fix.Plan) bool {
		return len(o.packages) > 0 && !slices.ContainsFunc(o.packages, func(name string) bool { return sameName(name, plan.Name) })
	})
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
	fmt.Fprintln(a.Stdout, report.Plain(fmt.Sprintf("%s: %s, needs %s or later", plan.Name, strings.Join(plan.From(), ", "), plan.To())))
}

func (a *App) describe(plan fix.Plan, outcome fix.Outcome) {
	fmt.Fprintf(a.Stdout, "  %s, now %s: %d resolved, %d left, %d new\n",
		outcome.Status, report.Plain(outcome.Version(plan)), len(outcome.Resolved), len(outcome.Remaining), len(outcome.Introduced))
	if outcome.Detail != "" {
		fmt.Fprintf(a.Stdout, "  %s\n", strings.ReplaceAll(report.Printable(outcome.Detail), "\n", "\n  "))
	}
}
