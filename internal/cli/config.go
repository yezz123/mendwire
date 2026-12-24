package cli

import (
	"errors"
	"fmt"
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
			cfg, path, err := ownConfig(strings.Join(args, ""))
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(a.Stdout, "%s is valid. Mode: %s, repositories: %d.\n", path, cfg.Mode, len(cfg.Repositories))
			return err
		},
	})
	return command
}

// ownConfig reads the named file, or the one in the current folder. There has to
// be one.
func ownConfig(path string) (config.Config, string, error) {
	cfg, path, err := loadConfig(path, ".")
	if err == nil && path == "" {
		err = errors.New("there is no mendwire.yml in this folder")
	}
	return cfg, path, err
}

// loadConfig reads the named file, or looks for one in dir when path is empty.
func loadConfig(path, dir string) (config.Config, string, error) {
	if path != "" {
		cfg, err := config.Load(path)
		return cfg, path, err
	}
	return config.Discover(dir)
}
