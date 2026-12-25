package cli

import (
	"bytes"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/journal"
	"github.com/yezz123/mendwire/internal/tui"
)

func TestTUINeedsATerminal(t *testing.T) {
	t.Parallel()
	app := newApp(t)
	contains(t, app.do(ExitError, "tui"), "this needs a terminal", "mendwire --help")
	file, err := os.Create(filepath.Join(t.TempDir(), "file"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	app.Stdin = file // like `mendwire tui < file`
	contains(t, app.do(ExitError, "ui"), "this needs a terminal")
}

func TestStartable(t *testing.T) {
	t.Parallel()
	cfg := config.Default()
	cfg.Repositories = []config.Repository{{Name: "acme/shop"}}
	cfg.Tracker.Repository = "acme/security"
	cfg.Triage.Mode = config.TriageSuggest
	var asks []string
	for _, command := range startable(cfg, "mendwire.yml", "mendwire.yml") {
		line := strings.Join(command.Args, " ")
		if command.Missing != "" {
			t.Errorf("%s: %s", line, command.Missing)
		}
		if command.Asks != "" {
			asks = append(asks, strings.TrimSuffix(line, " --config mendwire.yml"))
		}
		// The help comes only when the command and its flags exist.
		contains(t, newApp(t).do(ExitOK, append(slices.Clone(command.Args), "--help")...), "Usage:")
		for _, flag := range []string{"--post", "--max-cost", "--team", "--forget"} {
			if slices.Contains(command.Args, flag) {
				t.Errorf("%s has %s", line, flag)
			}
		}
	}
	if want := []string{"fix", "triage", "run", "publish", "access create-app"}; !slices.Equal(asks, want) {
		t.Errorf("these ask first: %q, want %q", asks, want)
	}

	// A file that nobody named stays one that was only found.
	missing := 0
	for _, command := range startable(config.Default(), "", "") {
		if slices.Contains(command.Args, "--config") {
			t.Errorf("%q names a file", command.Args)
		}
		if command.Missing != "" {
			missing++
		}
	}
	if missing != 4 {
		t.Errorf("%d commands cannot work without a mendwire.yml, want 4", missing)
	}
}

func TestScreen(t *testing.T) {
	t.Parallel()
	app := newApp(t)
	page := project(t, map[string]string{"mendwire.json": `{"protocol":2}`, "index.html": "the page"})
	folder := filepath.Join(t.TempDir(), "journal")
	app.Journal = folder
	screen := app.screen(config.Default(), "", dashboardOptions{app: page, port: -1})
	if err := screen.Journal.TurnOn(); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if code := screen.Start(t.Context(), []string{"digest", "--config", filepath.Join(page, "missing.yml")}, &out, nil); code != ExitError {
		t.Errorf("exit %d", code)
	}
	contains(t, out.String(), "missing.yml")
	if runs, err := (&journal.Reader{Folder: folder}).Runs(time.Now()); err != nil || len(runs) != 1 {
		t.Errorf("runs %v, %v", runs, err)
	}

	// Two dashboards cannot have the same port, so the second one takes another.
	var pages []tui.Page
	for range 2 {
		site, err := screen.Serve(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		pages = append(pages, site)
	}
	if pages[0].Address == pages[1].Address {
		t.Errorf("both are on %s", pages[0].Address)
	}
	for _, site := range pages {
		request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, site.Address, nil)
		if err != nil {
			t.Fatal(err)
		}
		answer, err := http.DefaultTransport.RoundTrip(request)
		if err != nil {
			t.Fatal(err)
		}
		_ = answer.Body.Close()
		if answer.StatusCode >= http.StatusBadRequest {
			t.Errorf("%s: %d", site.Address, answer.StatusCode)
		}
		site.Stop()
		if err := <-site.Ended; err != nil {
			t.Error(err)
		}
	}
	if app.stdout.Len()+app.stderr.Len() > 0 { // it would be in the middle of the screen
		t.Errorf("printed %q and %q", app.stdout.String(), app.stderr.String())
	}

	if screen.Still {
		t.Error("signs do not move, and nobody asked for that")
	}
	app.Getenv = environment(map[string]string{journalVariable: "off", "NO_COLOR": "1"})
	screen = app.screen(config.Default(), "", dashboardOptions{})
	if screen.Journal.On || screen.Journal.Never == "" || !screen.Still {
		t.Errorf("the journal is %+v, still is %t", screen.Journal, screen.Still)
	}
}
