package cli

import (
	"errors"
	"fmt"

	"github.com/spf13/cobra"
)

func (a *App) digestCommand() *cobra.Command {
	var configPath string
	var post bool
	command := &cobra.Command{
		Use:   "digest",
		Short: "Summarise the past week from the tracking issues",
		Args:  cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			cfg, _, err := loadConfig(configPath, ".")
			if err != nil {
				return err
			}
			if cfg.Tracker.Repository == "" {
				return errors.New("the digest needs tracker.repository in the configuration")
			}
			issues, err := a.tracker(cfg)
			if err != nil {
				return err
			}
			title, text, err := issues.Digest(command.Context())
			if err != nil {
				return err
			}
			if !post {
				_, err = fmt.Fprintf(a.Stdout, "# %s\n\n%s", title, text)
				return err
			}
			url, err := issues.Post(command.Context(), title, text)
			if err == nil {
				_, err = fmt.Fprintln(a.Stdout, url)
			}
			return err
		},
	}
	command.Flags().StringVarP(&configPath, "config", "c", "", "configuration file (default: mendwire.yml here)")
	command.Flags().BoolVar(&post, "post", false, "post the summary as an issue instead of printing it")
	return command
}
