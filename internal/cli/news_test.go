package cli

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/githubtest"
	"github.com/yezz123/mendwire/internal/gittest"
)

// newsroom is an App that looks after two projects. Only one of them uses left-pad.
// CISA's list can change, and can be out of reach.
type newsroom struct {
	*testApp

	config, packages, told, output string
	kev                            string
}

// noTools fails the test when a command starts a program.
type noTools struct{ t *testing.T }

func (noTools) Available(string) bool { return true }

func (n noTools) Run(_ context.Context, command execx.Command) (string, error) {
	n.t.Errorf("it started %s", command.String())
	return "", errors.New("no programs here")
}

func newNewsroom(t *testing.T) *newsroom {
	t.Helper()
	room := &newsroom{testApp: newApp(t), kev: `[{"cveID":"CVE-2020-1","dateAdded":"2020-01-02"}]`}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if room.kev == "" {
			http.Error(w, "out of order", http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte(`{"vulnerabilities":` + room.kev + `}`))
	}))
	t.Cleanup(server.Close)
	room.Endpoints.KEV = server.URL
	base := origin(t)
	blog := filepath.Join(base, "acme", "blog.git")
	writeFiles(t, blog, map[string]string{"package-lock.json": strings.ReplaceAll(lockfile("1.0.0"), "left-pad", "ink")})
	gittest.Init(t, blog)
	room.Endpoints.Clone = base + "/"
	room.config = settings(t, "version: 1\nmode: report\nsources: {vendor: false, zero_wire: false, epss: false}\nrepositories: [{name: acme/web}, {name: acme/blog}]\ntracker: {repository: acme/security}\n")
	dir := t.TempDir()
	room.packages, room.told, room.output = filepath.Join(dir, "packages.json"), filepath.Join(dir, "told.json"), filepath.Join(dir, "output")
	room.Getenv = environment(map[string]string{"GITHUB_OUTPUT": room.output})
	return room
}

func (n *newsroom) run(args ...string) {
	n.t.Helper()
	n.do(ExitOK, append([]string{"run", "-c", n.config, "-o", filepath.Join(n.t.TempDir(), "results"), "--packages", n.packages}, args...)...)
}

// look returns what the command printed, and the names in the output of the step.
func (n *newsroom) look(exit int, args ...string) (text, repositories string) {
	n.t.Helper()
	if err := os.RemoveAll(n.output); err != nil {
		n.t.Fatal(err)
	}
	text = n.do(exit, append([]string{"news", "-c", n.config, "--packages", n.packages, "--told", n.told}, args...)...)
	return text, strings.TrimSuffix(strings.TrimPrefix(read(n.t, n.output), "repositories="), "\n")
}

func TestNewsStartsARunOnlyForWhoIsConcerned(t *testing.T) {
	t.Parallel()
	room := newNewsroom(t)
	room.run()

	// Nothing is new. That starts nothing, and needs neither Git nor a model.
	room.Runner = noTools{t}
	if text, names := room.look(ExitOK); names != "" || !strings.Contains(text, "Nothing is new.") || !strings.Contains(text, "the packages of 2 projects") {
		t.Fatalf("%q has news:\n%s", names, text)
	}

	room.kev = ""
	text, names := room.look(ExitError)
	contains(t, text, "not everything could be read", "cisa-kev", "there may be news that is not here")
	if names != "" {
		t.Errorf("%q has news, although nobody knows", names)
	}

	room.kev = `[{"cveID":"CVE-2026-1","dateAdded":"2026-12-25"}]`
	summary := filepath.Join(t.TempDir(), "summary.md")
	text, names = room.look(ExitOK, "--summary", summary)
	contains(t, text, "| acme/web | [CVE-2026-1](", "attackers use it", "mendwire run --repository acme/web")
	if names != "acme/web" || !strings.Contains(text, read(t, summary)) {
		t.Errorf("%q has news, and the summary is\n%s", names, read(t, summary))
	}
	if text, names := room.look(ExitOK); names != "" {
		t.Errorf("the same news again for %q:\n%s", names, text)
	}

	// The run for one project keeps what is known about the other one.
	room.Runner = localTools{}
	room.run("--repository", "acme/web")
	if err := os.Remove(room.told); err != nil {
		t.Fatal(err)
	}
	if text, names := room.look(ExitOK); names != "" || !strings.Contains(text, "the packages of 2 projects") {
		t.Errorf("the run has seen it already, but %q has news:\n%s", names, text)
	}
}

func TestNewsAboutAPush(t *testing.T) {
	t.Parallel()
	room := newNewsroom(t)
	room.run("--repository", "acme/web,acme/blog")
	hub := githubtest.New(t)
	hub.Branches["main"] = "c9" // GitHub does not know the commit that the run saw
	room.Endpoints.GitHub = hub.URL()
	room.Getenv = environment(map[string]string{"GITHUB_OUTPUT": room.output, readTokenVariable: githubtest.Token})
	if _, names := room.look(ExitOK); names != "" {
		t.Errorf("nobody asked about pushes, but %q has news", names)
	}
	text, names := room.look(ExitOK, "--pushes")
	contains(t, text, "The branch has changed, and GitHub does not say which files")
	if names != "acme/web,acme/blog" {
		t.Errorf("%q has news", names)
	}
	hub.Branches["main"], hub.Compared["c9...c10"] = "c10", githubtest.Comparison{Status: "ahead", Files: []githubtest.File{{Name: "README.md"}}}
	if _, names := room.look(ExitOK, "--pushes"); names != "" {
		t.Errorf("only the README has changed, but %q has news", names)
	}
	hub.Refuse = func(*http.Request) bool { return true }
	text, _ = room.look(ExitError, "--pushes")
	contains(t, text, "acme/web: could not see what was pushed")
}

func TestNewsNeedsAList(t *testing.T) {
	t.Parallel()
	room := newNewsroom(t)
	text, names := room.look(ExitError)
	contains(t, text, "no run has saved the packages of any repository yet")
	if names != "" {
		t.Errorf("%q has news", names)
	}
	contains(t, room.do(ExitError, "news", "-c", room.config, "--severity", "bad"), "--severity must be low, medium, high or critical")
	for _, file := range []string{room.packages, room.told} {
		if err := os.WriteFile(file, []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
		contains(t, room.do(ExitError, "news", "-c", room.config, "--packages", room.packages, "--told", room.told), "is damaged, so delete it")
		if err := os.Remove(file); err != nil {
			t.Fatal(err)
		}
	}
}

// When the news cannot be written down, the next look would find it again. So it
// starts nothing.
func TestNewsThatCannotBeSavedStartsNothing(t *testing.T) {
	t.Parallel()
	room := newNewsroom(t)
	room.run()
	room.kev = `[{"cveID":"CVE-2026-1","dateAdded":"2026-12-25"}]`
	room.told = filepath.Join(t.TempDir(), "missing", "told.json")
	text := room.do(ExitError, "news", "-c", room.config, "--packages", room.packages, "--told", room.told)
	contains(t, text, "nothing was started, because the news could not be saved")
	if _, err := os.Stat(room.output); !errors.Is(err, os.ErrNotExist) {
		t.Error("the step has an output")
	}
}
