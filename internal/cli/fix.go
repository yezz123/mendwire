package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/fix"
	"github.com/yezz123/mendwire/internal/inventory"
	"github.com/yezz123/mendwire/internal/registry"
	"github.com/yezz123/mendwire/internal/scan"
)

func (a *App) fixCommand() *cobra.Command {
	var configPath string
	var packages []string
	var all, dryRun bool
	command := &cobra.Command{
		Use:   "fix [DIR]",
		Short: "Update vulnerable dependencies and runtimes in a project",
		Long: "Fix updates what `mendwire check` would fail on, using the project's own package\n" +
			"manager, and scans again to confirm the result. It changes files in DIR and nothing\n" +
			"else: review the difference and run your tests before you commit it.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(command *cobra.Command, args []string) error {
			dir := "."
			if len(args) == 1 {
				dir = args[0]
			}
			return a.fix(command.Context(), dir, configPath, packages, all, dryRun)
		},
	}
	flags := command.Flags()
	flags.StringVarP(&configPath, "config", "c", "", "configuration file (default: mendwire.yml in DIR)")
	flags.StringArrayVarP(&packages, "package", "p", nil, "only update this package or runtime (repeatable)")
	flags.BoolVar(&all, "all", false, "also fix vulnerabilities below the fail_on severity")
	flags.BoolVar(&dryRun, "dry-run", false, "list the updates without making them")
	return command
}

func (a *App) fix(ctx context.Context, dir, configPath string, packages []string, all, dryRun bool) error {
	cfg, _, err := loadConfig(configPath, dir)
	if err != nil {
		return err
	}
	engine := a.engine(cfg)
	check := func(ctx context.Context, dir string) (scan.Result, error) {
		found, err := inventory.Project(dir, cfg.Reading(config.Repository{}))
		if err != nil {
			return scan.Result{}, err
		}
		return engine.Scan(ctx, found), nil
	}
	before, err := check(ctx, dir)
	if err != nil {
		return err
	}
	if !before.Complete() {
		return fmt.Errorf("the check is incomplete: %s", strings.Join(before.Problems, "; "))
	}
	findings := before.Findings
	if !all {
		findings = before.Failing(cfg.Threshold(), true)
	}
	plans := fix.Plans(findings)
	if len(packages) > 0 {
		plans = slices.DeleteFunc(plans, func(plan fix.Plan) bool { return !slices.Contains(packages, plan.Name) })
	}
	if len(plans) == 0 {
		_, err := fmt.Fprintln(a.Stdout, "Nothing to update.")
		return err
	}

	fixer := &fix.Fixer{Runner: a.Runner, Images: registry.NewHub(a.http(), a.Endpoints.Hub), Scan: check}
	incomplete := false
	for _, plan := range plans {
		fmt.Fprintf(a.Stdout, "%s: %s, needs %s or later\n", plan.Name, strings.Join(plan.From(), ", "), plan.To())
		if dryRun {
			continue
		}
		outcome, err := fixer.Apply(ctx, dir, plan, before)
		if err != nil {
			return fmt.Errorf("%s: %w", plan.Name, err)
		}
		fmt.Fprintf(a.Stdout, "  %s, now %s: %d resolved, %d left, %d new\n", outcome.Status, outcome.Version(plan), len(outcome.Resolved), len(outcome.Remaining), len(outcome.Introduced))
		if outcome.Detail != "" {
			fmt.Fprintf(a.Stdout, "  %s\n", strings.ReplaceAll(outcome.Detail, "\n", "\n  "))
		}
		incomplete = incomplete || outcome.Status != fix.StatusFixed
	}
	if incomplete {
		return errors.New("some vulnerabilities are left")
	}
	return nil
}
