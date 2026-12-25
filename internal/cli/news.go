package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/news"
)

type newsOptions struct {
	configPath string
	packages   string
	told       string
	severity   string
	summary    string
	pushes     bool
}

func (a *App) newsCommand() *cobra.Command {
	var options newsOptions
	command := &cobra.Command{
		Use:   "news",
		Short: "Look whether something new concerns the packages of the last run",
		Long: "News compares the packages that `mendwire run --packages` has saved with what the sources\n" +
			"say now. It names the repositories for which a run is worth it: attackers began to use a\n" +
			"vulnerability in one of their packages, or a new one became known.\n\n" +
			"It asks no model, clones nothing, and starts nothing. In a step of a GitHub workflow, the\n" +
			"output `repositories` has the names, separated by commas. It is empty without news.\n\n" +
			"Exit codes: 0 when every source was read, with or without news, and 2 when one was not.",
		Example: "  mendwire run --packages packages.json\n" +
			"  mendwire news --packages packages.json --told told.json",
		Args: cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			cfg, err := centralConfig(options.configPath, nil)
			if err != nil {
				return err
			}
			return a.news(command.Context(), cfg, options)
		},
	}
	flags := command.Flags()
	flags.StringVarP(&options.configPath, "config", "c", "", "configuration file (default: mendwire.yml here)")
	flags.StringVar(&options.packages, "packages", "mendwire-packages.json", "file with the packages of the last run")
	flags.StringVar(&options.told, "told", "mendwire-told.json", "file that remembers the news, so that you hear of each only once")
	flags.StringVar(&options.severity, "severity", "", "lowest rating of a new vulnerability that counts (default: fail_on). One that attackers use always counts")
	flags.BoolVar(&options.pushes, "pushes", false, "a push that changes a lockfile counts too")
	flags.StringVar(&options.summary, "summary", "", "also write the news to this file, as Markdown")
	return command
}

func (a *App) news(ctx context.Context, cfg config.Config, options newsOptions) error {
	severity := cfg.Threshold()
	if options.severity != "" {
		var err error
		if severity, err = model.ParseSeverity(options.severity); err != nil || severity == model.SeverityUnknown {
			return fmt.Errorf("--severity must be low, medium, high or critical, not %q", options.severity)
		}
	}
	list, err := news.Load(options.packages)
	if err != nil {
		return err
	}
	told, err := news.Load(options.told)
	if err != nil {
		return err
	}
	cfg.Sources.EPSS = false // a score changes every day, and decides nothing here
	looker := &news.Looker{Config: cfg, Engine: a.engine(cfg), Severity: severity, Now: time.Now}
	if options.pushes {
		looker.Host = a.github(a.githubToken()).With(a.readToken)
	}
	found, err := looker.Look(ctx, list, told)
	if err != nil {
		return err
	}
	// Only news that is written down may start a run. Otherwise the next look would
	// start another one.
	if err := told.Save(options.told); err != nil {
		return fmt.Errorf("nothing was started, because the news could not be saved: %w", err)
	}
	if err := a.workflow().setOutputs([]output{{"repositories", strings.Join(found.Repositories(), ",")}}); err != nil {
		return err
	}
	text := found.Markdown()
	if options.summary != "" {
		err = writeText(options.summary, text)
	}
	if _, printed := fmt.Fprint(a.Stdout, text); printed != nil {
		err = errors.Join(err, printed)
	}
	if len(found.Problems) > 0 {
		err = errors.Join(err, errors.New("could not read everything, so there may be news that is not here"))
	}
	return err
}

// savePackages keeps what the run found for `mendwire news`. What the last runs found
// in other repositories stays.
func (a *App) savePackages(options runOptions, results bundle.Bundle) error {
	if options.packages == "" {
		return nil
	}
	cfg, _, err := ownConfig(options.configPath) // with every repository, not only those of this run
	if err != nil {
		return err
	}
	list, err := news.Load(options.packages)
	if err != nil {
		a.logger().Warn("the old list of packages is lost, so mendwire news only knows the repositories of this run", "error", err)
	}
	list.Update(results.Repositories, cfg.Repositories)
	if err := list.Save(options.packages); err != nil {
		return fmt.Errorf("the packages could not be saved for mendwire news: %w", err)
	}
	return nil
}
