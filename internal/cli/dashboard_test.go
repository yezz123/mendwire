package cli

import (
	"context"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/journal"
)

func TestDashboard(t *testing.T) {
	t.Parallel()
	page := project(t, map[string]string{"mendwire.json": `{"protocol":2}`, "index.html": "the page"})
	folder := filepath.Join(t.TempDir(), "journal")
	app, out := newApp(t), &screen{more: make(chan struct{}, 9)}
	app.Stdout, app.Journal = out, folder
	ctx, stop := context.WithCancel(t.Context())
	ended := make(chan int, 1)
	go func() { ended <- app.Run(ctx, []string{"dashboard", "--no-browser", "--port", "0", "--app", page}) }()
	<-out.more // about the journal, which the first start turns on
	<-out.more
	out.mu.Lock()
	address := regexp.MustCompile(`http://127\.0\.0\.1:\S+`).FindString(out.text.String())
	out.mu.Unlock()
	jar, _ := cookiejar.New(nil)
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, address, nil)
	if err != nil {
		t.Fatal(err)
	}
	answer, err := (&http.Client{Jar: jar}).Do(request)
	if err != nil {
		t.Fatal(err)
	}
	_ = answer.Body.Close()
	if answer.StatusCode != http.StatusOK {
		t.Errorf("%s: %d", address, answer.StatusCode)
	}
	stop()
	if code := <-ended; code != ExitOK {
		t.Errorf("exit %d", code)
	}

	// The next command writes into the journal, until the person has enough.
	app = newApp(t)
	app.Journal = folder
	app.do(ExitError, "digest", "--config", filepath.Join(page, "missing.yml"))
	if runs, err := (&journal.Reader{Folder: folder}).Runs(time.Now()); err != nil || len(runs) != 1 {
		t.Errorf("runs %v, %v", runs, err)
	}
	contains(t, app.do(ExitOK, "dashboard", "--forget"), "is gone")
	if _, err := os.Stat(folder); !os.IsNotExist(err) {
		t.Errorf("the journal is still there: %v", err)
	}
}

func TestDashboardThatCannotStart(t *testing.T) {
	t.Parallel()
	app := newApp(t)
	app.Journal = filepath.Join(t.TempDir(), "journal")
	contains(t, app.do(ExitError, "dashboard", "--no-browser"), "make dashboard")
	contains(t, app.do(ExitError, "dashboard", "--no-browser", "--app", t.TempDir()), "does not hold the dashboard")
	app.Getenv = environment(map[string]string{journalVariable: "off"})
	contains(t, app.do(ExitError, "dashboard", "--no-browser"), "MENDWIRE_JOURNAL=off")
	if text := app.do(ExitError, "dashboard", "--forget"); !strings.Contains(text, "turns it off") {
		t.Error(text)
	}
}
