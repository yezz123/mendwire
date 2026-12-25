package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"github.com/yezz123/mendwire/internal/access"
	"github.com/yezz123/mendwire/internal/agent"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/report"
)

func (a *App) accessCommand() *cobra.Command {
	var configPath string
	var asJSON bool
	command := &cobra.Command{
		Use:   "access",
		Short: "Show what Mendwire can reach from here, and what is missing",
		Long: "Access looks for the login of the gh command, for GitHub Apps and for tokens. With a\n" +
			"mendwire.yml it also asks GitHub about every repository in it, and looks for the keys and\n" +
			"the programs that it needs. It changes nothing, and never shows a key.\n\n" +
			"It ends with exit code 2 when something is missing.",
		Example: "  mendwire access\n" +
			"  mendwire access create-app\n" +
			"  mendwire access create-app --org acme",
		Args: cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			cfg, _, err := loadConfig(configPath, ".")
			if err != nil {
				return err
			}
			items := a.checkAccess(command.Context(), a.keys(), cfg)
			if asJSON {
				encoder := json.NewEncoder(a.Stdout)
				encoder.SetIndent("", "  ")
				err = encoder.Encode(items)
			} else {
				err = writeAccess(a.Stdout, items)
			}
			missing := 0
			for _, item := range items {
				if item.Blocks() {
					missing++
				}
			}
			if missing > 0 {
				err = errors.Join(err, fmt.Errorf("%s to look at", report.Count(missing, "thing")))
			}
			return err
		},
	}
	command.Flags().StringVarP(&configPath, "config", "c", "", "configuration file (default: mendwire.yml here, if there is one)")
	command.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	command.AddCommand(a.createAppCommand())
	return command
}

// checkAccess adds the models, which the agent knows best.
func (a *App) checkAccess(ctx context.Context, keys *access.Keys, cfg config.Config) []access.Item {
	host := a.host(cfg)
	var uses []use
	if cfg.Triage.Mode.Asks() {
		uses = append(uses, forTriage(cfg)...)
	}
	if cfg.Plan.Enabled {
		uses = append(uses, forPlan(cfg)...)
	}
	if cfg.Agent.Enabled {
		uses = append(uses, forRepairs(cfg)...)
	}
	untested := a.untested(cfg, uses)
	var needs []access.Need
	for _, one := range uses {
		problem := host.CanUse(one.model)
		if one.alone {
			problem = (&agent.Planner{Host: host}).CanUse(one.model)
		}
		needs = append(needs, access.Need{
			For: one.job, Model: one.model, Problem: problem,
			Untested: a.Tests != "" && a.Getenv("CI") == "" && slices.Contains(untested, one),
		})
	}
	return keys.Check(ctx, cfg, needs)
}

func writeAccess(w io.Writer, items []access.Item) error {
	width := 0
	for _, item := range items {
		width = max(width, utf8.RuneCountInString(report.Plain(item.Name)))
	}
	var text strings.Builder
	var group access.Group
	for _, item := range items {
		if item.Group != group {
			group = item.Group
			fmt.Fprintln(&text, strings.ToUpper(string(group)))
		}
		fmt.Fprintf(&text, "  %-*s  %-8s  %s\n", width, report.Plain(item.Name), item.State, report.Plain(item.Text))
		if item.State != access.Optional && item.Fix != "" {
			fmt.Fprintf(&text, "  %-*s  %-8s  %s\n", width, "", "", item.Fix)
		}
	}
	_, err := io.WriteString(w, text.String())
	return err
}

func (a *App) createAppCommand() *cobra.Command {
	var organization, name string
	var workflows, stay bool
	command := &cobra.Command{
		Use:   "create-app",
		Short: "Create a GitHub App of your own for Mendwire",
		Long: "Create-app opens a page in your browser that leads to GitHub. The form there is filled in\n" +
			"already, and you confirm it. The app is private. It can write contents, pull requests,\n" +
			"issues and workflows, and read the logs of checks, in the repositories that you choose\n" +
			"afterwards.\n\n" +
			"Its key is saved in your user's settings folder, and never in a repository. After that,\n" +
			"`mendwire run` gets tokens from it that can only read, and `mendwire publish` gets some\n" +
			"that can write. Each lasts an hour.\n\n" +
			"Only scanners.fix_workflows changes workflows. If you will not use it, --workflows=false\n" +
			"leaves that permission out.",
		Args: cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			return a.createApp(command.Context(), &access.Setup{Name: name, NoWorkflows: !workflows}, organization, !stay)
		},
	}
	command.Flags().StringVar(&organization, "org", "", "make the app for this organization (default: your own account)")
	command.Flags().StringVar(&name, "name", "", "name of the app, up to 34 characters (default: mendwire - and the account)")
	command.Flags().BoolVar(&workflows, "workflows", true, "ask for the permission to change GitHub Actions workflows")
	command.Flags().BoolVar(&stay, "no-browser", false, "only print the address of the page")
	return command
}

// setupTime is how long create-app waits for a person. GitHub's code lasts as long.
const setupTime = time.Hour

func (a *App) createApp(ctx context.Context, setup *access.Setup, organization string, browser bool) error {
	var listen net.ListenConfig
	listener, err := listen.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	address := "http://" + listener.Addr().String()
	created := make(chan github.App, 1)
	setup.Keys, setup.Address, setup.Done = a.keys(), address, func(app github.App) { created <- app }
	mux := http.NewServeMux()
	setup.Routes(mux)
	server := &http.Server{Handler: access.Here(listener.Addr(), mux), ReadHeaderTimeout: 10 * time.Second}
	failed := make(chan error, 1)
	go func() { failed <- server.Serve(listener) }()
	defer func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second) // the last page is still on its way
		defer cancel()
		_ = server.Shutdown(ctx)
	}()

	page := address + access.NewPath
	if organization != "" {
		page += "?org=" + url.QueryEscape(organization)
	}
	fmt.Fprintf(a.Stdout, "Create the app on this page:\n  %s\n", page)
	if browser {
		a.open(ctx, page)
	}
	select {
	case app := <-created:
		_, err := fmt.Fprintf(a.Stdout, "%s is ready, and its key is saved. Now choose its repositories:\n  %s\n"+
			"If you want it to have the logo of Mendwire, download that from the page in your browser, and upload it here:\n  %s\n"+
			"Then `mendwire access` shows what it can reach.\n",
			report.Plain(app.Name), access.InstallPage(app), access.SettingsPage(app))
		return err
	case err := <-failed:
		return err
	case <-time.After(setupTime):
		return errors.New("nobody finished the page within an hour")
	case <-ctx.Done():
		return ctx.Err()
	}
}

// open shows a page in the person's browser. When that does not work, the person
// still has the address.
func (a *App) open(ctx context.Context, page string) {
	if command := opener(runtime.GOOS, page); a.Runner.Available(command.Name) {
		_, _ = a.Runner.Run(ctx, command)
	}
}

// opener returns the program that shows a page on an operating system.
func opener(system, page string) execx.Command {
	command := execx.Command{Timeout: 10 * time.Second}
	switch system {
	case "darwin":
		command.Name, command.Args = "open", []string{page}
	case "windows":
		command.Name, command.Args = "rundll32", []string{"url.dll,FileProtocolHandler", page}
	default:
		// Without setsid, a browser that starts now would end with xdg-open.
		command.Name, command.Args = "setsid", []string{"--fork", "xdg-open", page}
	}
	return command
}
