package cli

import (
	"fmt"

	"github.com/spf13/cobra"
)

func (a *App) digestCommand() *cobra.Command {
	var configPath string
	var post bool
	command := &cobra.Command{
		Use:   "digest",
		Short: "Summarise the past week from the tracking issues",
		Long: "Digest reads the issues in tracker.repository and prints what is open, what is late,\n" +
			"what was solved and what the agent cost. With --post it writes the summary into an\n" +
			"issue and closes the earlier ones.\n\n" +
			"In a workflow of tracker.repository, GITHUB_TOKEN is enough. Elsewhere it needs\n" +
			writeTokenVariable + ".",
		Args: cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			cfg, _, err := ownConfig(configPath)
			if err != nil {
				return err
			}
			if post && cfg.Tracker.Repository == "" { // the workflow runs this for everybody
				_, err := fmt.Fprintln(a.Stdout, "Nothing to post: no tracker is configured.")
				return err
			}
			issues, err := a.tracker(command.Context(), cfg)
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
			if url != "" {
				fmt.Fprintln(a.Stdout, url)
			}
			return err
		},
	}
	command.Flags().StringVarP(&configPath, "config", "c", "", "configuration file (default: mendwire.yml here)")
	command.Flags().BoolVar(&post, "post", false, "post the summary as an issue instead of printing it")
	return command
}
