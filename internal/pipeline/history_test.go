package pipeline

import (
	"context"
	"encoding/json"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/gittest"
	"github.com/yezz123/mendwire/internal/scan"
	"github.com/yezz123/mendwire/internal/scanner"
)

// gitleaks finds each line with the word "secret". For the older commits it asks
// Git in the clone, with the options that the real one would pass on.
type gitleaks struct {
	t       *testing.T
	message string // what it says about older commits, which means that Git failed
	read    int    // how many commits it read in the last run, or -1
}

type leaked struct {
	RuleID, File, Commit string
	StartLine            int
}

func (*gitleaks) Available(string) bool { return true }

func (g *gitleaks) Run(_ context.Context, command execx.Command) (string, error) {
	mount := command.Args[slices.Index(command.Args, "--mount")+1]
	dir := strings.TrimSuffix(strings.TrimPrefix(mount, `type=bind,"source=`), `",target=/src,readonly`)
	found := []leaked{}
	index := slices.IndexFunc(command.Args, func(arg string) bool { return strings.HasPrefix(arg, "--log-opts=") })
	if index < 0 {
		found = g.files(dir)
	} else {
		found = append(found, g.commits(dir, strings.Fields(strings.TrimPrefix(command.Args[index], "--log-opts=")))...)
		_, _ = io.WriteString(command.Stderr, g.message)
	}
	return "", json.NewEncoder(command.Stdout).Encode(found)
}

func (g *gitleaks) files(dir string) []leaked {
	found := []leaked{}
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			if entry != nil && entry.Name() == ".git" {
				return filepath.SkipDir
			}
			return err
		}
		text, err := os.ReadFile(path)
		name, _ := filepath.Rel(dir, path)
		for i, line := range strings.Split(string(text), "\n") {
			if strings.Contains(line, "secret") {
				found = append(found, leaked{RuleID: "key", File: "/src/" + filepath.ToSlash(name), StartLine: i + 1})
			}
		}
		return err
	})
	if err != nil {
		g.t.Error(err)
	}
	return found
}

var hunk = regexp.MustCompile(`^@@ -\S+ \+(\d+)`)

func (g *gitleaks) commits(dir string, options []string) []leaked {
	var found []leaked
	at := leaked{RuleID: "key"}
	g.read = 0
	for line := range strings.Lines(gittest.Git(g.t, dir, append([]string{"log", "-p", "-U0"}, options...)...)) {
		line = strings.TrimSuffix(line, "\n")
		if commit, ok := strings.CutPrefix(line, "commit "); ok {
			at.Commit = commit
			g.read++
		} else if file, ok := strings.CutPrefix(line, "+++ b/"); ok {
			at.File = file
		} else if match := hunk.FindStringSubmatch(line); match != nil {
			at.StartLine, _ = strconv.Atoi(match[1])
		} else if strings.HasPrefix(line, "+") && at.StartLine > 0 {
			if strings.Contains(line, "secret") {
				found = append(found, at)
			}
			at.StartLine++
		}
	}
	return found
}

func TestSecretsInOlderCommits(t *testing.T) {
	t.Parallel()
	origin := gittest.Repository(t, map[string]string{"deleted.txt": "one\nsecret\n", "moved.txt": "secret\n", "hidden.env": "secret\n", ".gitattributes": "*.env -diff\n", "tests/key.txt": "secret\n"})
	for _, name := range []string{"deleted.txt", "hidden.env", "tests/key.txt"} {
		gittest.Git(t, origin, "rm", "--quiet", name)
	}
	gittest.Write(t, origin, "moved.txt", "a new first line\nsecret\n")
	gittest.Commit(t, origin)
	for _, name := range []string{"side", "tagged"} { // neither is a part of main
		gittest.Git(t, origin, "switch", "--quiet", "--create", name, "main")
		gittest.Write(t, origin, name+".txt", "secret\n")
		gittest.Commit(t, origin)
		gittest.Write(t, origin, name+".txt", "fine\n")
		gittest.Commit(t, origin)
	}
	gittest.Git(t, origin, "tag", "v1")
	gittest.Git(t, origin, "switch", "--quiet", "main")
	gittest.Git(t, origin, "branch", "--quiet", "-D", "tagged")

	// A clone of a path would copy the commits of deleted branches too.
	address := "file://" + origin
	fake, path := &gitleaks{t: t}, filepath.Join(t.TempDir(), "memory.json")
	cfg := config.Default()
	cfg.Mode, cfg.Repositories = config.ModeReport, []config.Repository{{Name: "acme/web"}}
	cfg.Scanners = config.Scanners{Gitleaks: true, GitleaksHistory: true}
	cfg.ExcludePaths = []string{"tests"}
	// check runs Mendwire, and compares the files of the older secrets and the
	// number of commits that were read, without those that only delete something.
	check := func(step string, read int, files ...string) bundle.Repository {
		t.Helper()
		fake.read = -1
		pipeline := &Pipeline{
			Config: cfg, Engine: &scan.Engine{}, Runner: execx.System{}, Memory: LoadMemory(path), Scanner: &scanner.Scanner{Runner: fake, Config: cfg.Scanners},
			CloneURL: func(string) string { return address }, Log: slog.New(slog.NewTextHandler(t.Output(), nil)),
		}
		out := t.TempDir()
		if _, err := pipeline.Run(t.Context(), out); err != nil {
			t.Fatal(err)
		}
		saved, err := bundle.Read(out)
		if err != nil {
			t.Fatal(err)
		}
		found := saved.Repositories[0]
		var old []string
		for _, weakness := range found.Weaknesses.Found {
			if scanner.CheckOf(weakness) == scanner.GitleaksHistory {
				old = append(old, weakness.File)
				if line := gittest.Git(t, origin, "show", weakness.Commit+":"+weakness.File); !strings.Contains(strings.Split(line, "\n")[weakness.Line-1], "secret") {
					t.Errorf("%s: line %d of %s has no secret in %s", step, weakness.Line, weakness.File, weakness.Commit)
				}
			}
		}
		if !slices.Equal(old, files) || fake.read != read || len(found.Weaknesses.Problems) > 0 || !slices.Contains(found.Weaknesses.Checked, scanner.GitleaksHistory) {
			t.Errorf("%s: read %d commits and found %q, want %d and %q; %+v", step, fake.read, old, read, files, found.Weaknesses)
		}
		return found
	}

	first := check("the first run", 6, "deleted.txt", "hidden.env", "side.txt", "tagged.txt")
	if current := first.Weaknesses.Secrets(); !slices.Equal(current, []string{"moved.txt"}) {
		t.Errorf("the current files with secrets are %q", current)
	}
	check("nothing changed", -1, "deleted.txt", "hidden.env", "side.txt", "tagged.txt")

	gittest.Git(t, origin, "rm", "--quiet", "moved.txt")
	gittest.Commit(t, origin)
	check("a secret that somebody deleted", 0, "deleted.txt", "hidden.env", "moved.txt", "side.txt", "tagged.txt")

	cfg.Ignore = []config.Ignore{{ID: "gitleaks/key", Path: "deleted.txt", Reason: "revoked"}}
	gittest.Write(t, origin, "code.txt", "fine\n")
	gittest.Commit(t, origin)
	accepted := check("an accepted secret and a new commit", 1, "hidden.env", "moved.txt", "side.txt", "tagged.txt")
	if len(accepted.Weaknesses.Accepted) != 1 || accepted.Weaknesses.Accepted[0].Commit == "" {
		t.Errorf("accepted: %+v", accepted.Weaknesses.Accepted)
	}

	// A new branch starts in the middle of a deleted one.
	gittest.Git(t, origin, "switch", "--quiet", "--create", "next", "side~1")
	gittest.Write(t, origin, "next.txt", "secret\n")
	gittest.Commit(t, origin)
	gittest.Git(t, origin, "switch", "--quiet", "main")
	gittest.Git(t, origin, "branch", "--quiet", "-D", "side")
	check("a branch with another name", 2, "hidden.env", "moved.txt", "next.txt", "side.txt", "tagged.txt")
	gittest.Git(t, origin, "branch", "--quiet", "-D", "next")
	check("a deleted branch", 0, "hidden.env", "moved.txt", "tagged.txt")

	gittest.Write(t, origin, ".gitleaksignore", "x\n")
	gittest.Commit(t, origin)
	check("other settings for Gitleaks", 6, "hidden.env", "moved.txt", "tagged.txt")

	fake.message = "ERR [git] fatal: bad object\n"
	gittest.Write(t, origin, "code.txt", "still fine\n")
	gittest.Commit(t, origin)
	pipeline := &Pipeline{
		Config: cfg, Runner: execx.System{}, Memory: LoadMemory(path), Scanner: &scanner.Scanner{Runner: fake, Config: cfg.Scanners},
		CloneURL: func(string) string { return address }, Log: slog.New(slog.DiscardHandler),
	}
	failed := bundle.Repository{Name: "acme/web", Commit: gittest.Git(t, origin, "rev-parse", "HEAD"), Weaknesses: scanner.Weaknesses{Checked: []string{scanner.Gitleaks}}}
	dir := filepath.Join(t.TempDir(), "clone")
	pipeline.addOldSecrets(t.Context(), cfg.Repositories[0], &failed, dir)
	want := "could not look for secrets in older commits: gitleaks could not read all commits; run it by hand to see why"
	if len(failed.Weaknesses.Checked) != 1 || !slices.Equal(failed.Weaknesses.Problems, []string{want}) {
		t.Errorf("after an error of Git: %+v", failed.Weaknesses)
	}
	if _, err := os.Stat(dir); err == nil {
		t.Error("the clone is still there")
	}
	if known := pipeline.Memory.history("acme/web"); known.Commit == failed.Commit {
		t.Error("the memory says that the unread commit was read")
	}
}

func TestOldHistoriesAreForgotten(t *testing.T) {
	t.Parallel()
	path, now := filepath.Join(t.TempDir(), "memory.json"), time.Now()
	memory := LoadMemory(path)
	for age, name := range map[time.Duration]string{historyAge: "acme/old", historyAge - time.Hour: "acme/recent"} {
		memory.keepHistory(name, history{Image: "x", Read: now.Add(-age)})
	}
	if memory.history("acme/old").Image != "" || memory.history("acme/recent").Image != "x" {
		t.Error("the wrong history counts")
	}
	if err := memory.Save(); err != nil {
		t.Fatal(err)
	}
	if saved := LoadMemory(path).state.Histories; len(saved) != 1 {
		t.Errorf("saved %v", saved)
	}
}
