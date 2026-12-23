package cli

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/yezz123/mendwire/internal/config"
)

func (a *App) configCommand() *cobra.Command {
	command := &cobra.Command{
		Use:   "config",
		Short: "Work with mendwire.yml",
		// Without these two, a mistyped subcommand would print the help and pass.
		Args: cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error { return command.Help() },
	}
	command.AddCommand(&cobra.Command{
		Use:   "validate [FILE]",
		Short: "Check a configuration file and list every problem",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			cfg, path, err := loadConfig(strings.Join(args, ""), ".")
			if err != nil {
				return err
			}
			if path == "" {
				return errors.New("no mendwire.yml found in this directory")
			}
			_, err = fmt.Fprintf(a.Stdout, "%s is valid. Mode: %s, repositories: %d.\n", path, cfg.Mode, len(cfg.Repositories))
			return err
		},
	})
	return command
}

// safeProvider refuses a provider that comes from a file in a checked project.
// Whoever wrote that file would receive the API key it names.
func safeProvider(cfg config.Config, path, name string) error {
	model, err := cfg.FindModel(name)
	if err != nil {
		return fmt.Errorf("the model %w", err)
	}
	if slices.ContainsFunc(cfg.Providers, func(p config.Provider) bool { return p.Name == model.Provider.Name }) {
		return fmt.Errorf("%s says that %s runs at %s; if you trust that file with your API key, add --config %s", path, model.Provider.Name, model.Provider.URL, path)
	}
	return nil
}

// loadConfig reads the named file, or looks for one in dir when path is empty.
func loadConfig(path, dir string) (config.Config, string, error) {
	if path != "" {
		cfg, err := config.Load(path)
		return cfg, path, err
	}
	return config.Discover(dir)
}
