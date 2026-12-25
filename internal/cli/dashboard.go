package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/spf13/cobra"

	"github.com/yezz123/mendwire/internal/access"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/dashboard"
	"github.com/yezz123/mendwire/internal/journal"
)

const (
	// dashboardVariable names the folder with the built page.
	dashboardVariable = "MENDWIRE_DASHBOARD"
	dashboardFolder   = "mendwire-dashboard"
	dashboardPort     = 4170
)

func (a *App) dashboardCommand() *cobra.Command {
	var options dashboardOptions
	var forget bool
	command := &cobra.Command{
		Use:   "dashboard",
		Short: "Show what Mendwire does on this computer, on a page in your browser",
		Long: "Dashboard opens a page with the use of tokens, the progress of the agents, the runs, the\n" +
			"pull requests, the triage, the log, and everything that waits for you. Only this computer\n" +
			"can open it, and it changes nothing.\n\n" +
			"The first start turns on a journal: from then on, commands on this computer write down\n" +
			"what they do, without prompts, code or keys. --forget deletes the journal and turns it\n" +
			"off. With a mendwire.yml, the page also shows what is open on GitHub.\n\n" +
			"You can use Mendwire without this. A release holds the page. For a program that you\n" +
			"built yourself, `make dashboard` builds it in a clone of Mendwire's repository.",
		Args: cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			if forget {
				return a.forget()
			}
			return a.dashboard(command.Context(), options)
		},
	}
	flags := command.Flags()
	flags.StringVarP(&options.configPath, "config", "c", "", "configuration file (default: mendwire.yml here, if there is one)")
	flags.StringVar(&options.app, "app", "", "folder with the built page (default: "+dashboardVariable+", or the page of this release, or "+dashboardFolder+" beside this program)")
	flags.IntVar(&options.port, "port", dashboardPort, "port on this computer; 0 takes any that is free")
	flags.BoolVar(&options.stay, "no-browser", false, "only print the address of the page")
	flags.BoolVar(&forget, "forget", false, "delete the journal, and write no new one")
	return command
}

type dashboardOptions struct {
	configPath, app string
	port            int
	stay            bool
}

// journalFolder is where the journal is, or will be.
func (a *App) journalFolder() string {
	if a.Getenv(journalVariable) == "off" {
		return ""
	}
	return cmp.Or(a.Journal, journal.Usual())
}

func (a *App) forget() error {
	folder := a.journalFolder()
	if folder == "" {
		return errors.New("there is no journal, because " + journalVariable + " turns it off")
	}
	if err := journal.Forget(folder); err != nil {
		return fmt.Errorf("the journal in %s is not gone: %w", folder, err)
	}
	_, err := fmt.Fprintf(a.Stdout, "The journal in %s is gone, and nothing is written down any more.\n", folder)
	return err
}

func (a *App) dashboard(ctx context.Context, options dashboardOptions) error {
	cfg, _, err := loadConfig(options.configPath, ".")
	if err != nil {
		return err
	}
	folder := a.journalFolder()
	if folder == "" {
		return errors.New("the dashboard shows the journal, and " + journalVariable + "=off turns that off")
	}
	site, err := a.site(ctx, a.source(cfg, folder), options)
	if err != nil {
		return err
	}
	if _, err := os.Stat(folder); errors.Is(err, os.ErrNotExist) {
		if err := journal.Create(folder); err != nil {
			return errors.Join(err, site.listener.Close())
		}
		fmt.Fprintf(a.Stdout, "From now on, Mendwire writes down what it does in %s.\n`mendwire dashboard --forget` deletes that and turns it off.\n\n", folder)
	}
	fmt.Fprintf(a.Stdout, "The dashboard is on this page, until you stop this command:\n  %s\n", site.address)
	if !options.stay {
		a.open(ctx, site.address)
	}
	return site.serve(ctx)
}

// source is where the dashboard and the terminal UI get what they show.
func (a *App) source(cfg config.Config, folder string) *dashboard.Source {
	return &dashboard.Source{
		Reader: &journal.Reader{Folder: folder}, Config: cfg, Keys: a.newKeys,
		Access: func(ctx context.Context) []access.Item { return a.checkAccess(ctx, a.newKeys(), cfg) },
	}
}

// site is a dashboard that listens, and answers once it is served.
type site struct {
	address  string // with the key that opens it
	listener net.Listener
	handler  http.Handler
	log      *log.Logger
}

func (a *App) site(ctx context.Context, source *dashboard.Source, options dashboardOptions) (*site, error) {
	app, err := a.dashboardApp(options.app)
	if err != nil {
		return nil, err
	}
	var listen net.ListenConfig
	listener, err := listen.Listen(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(options.port)))
	if err != nil {
		return nil, fmt.Errorf("%w; take another port with --port", err)
	}
	server := &dashboard.Server{App: app, Version: Version(), Source: source}
	handler, first, err := server.Start(listener.Addr())
	if err != nil {
		return nil, errors.Join(err, listener.Close())
	}
	return &site{"http://" + listener.Addr().String() + first, listener, handler, log.New(a.Stderr, "mendwire: ", 0)}, nil
}

// serve answers until the command is stopped, which is how this one ends well.
func (s *site) serve(ctx context.Context) error {
	server := &http.Server{Handler: s.handler, ReadHeaderTimeout: 10 * time.Second, ErrorLog: s.log}
	failed := make(chan error, 1)
	go func() { failed <- server.Serve(s.listener) }()
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		if err := server.Shutdown(ctx); err != nil {
			return server.Close()
		}
		return nil
	}
}

// dashboardApp finds the folder with the built page. It is empty when this program
// holds the page itself, which always fits.
func (a *App) dashboardApp(named string) (string, error) {
	if named = cmp.Or(named, a.Getenv(dashboardVariable)); named != "" {
		return named, nil
	}
	if dashboard.BuiltIn() {
		return "", nil
	}
	program, err := os.Executable()
	if err == nil {
		program, err = filepath.EvalSymlinks(program)
	}
	if err != nil {
		return "", err
	}
	folder := filepath.Join(filepath.Dir(program), dashboardFolder)
	if info, err := os.Stat(folder); err != nil || !info.IsDir() {
		return "", errors.New("this program was built without the page: install a release, or run `make dashboard` in a clone of https://github.com/yezz123/mendwire, and name the folder bin/" + dashboardFolder + " with --app")
	}
	return folder, nil
}
