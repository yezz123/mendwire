package pipeline

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/gittest"
	"github.com/yezz123/mendwire/internal/gitx"
	"github.com/yezz123/mendwire/internal/scanner"
)

// searcher answers as Gitleaks. A secret starts with "key-" and has ten letters
// and digits, and the columns are as wrong as those of the real one.
type searcher struct {
	tools
	runs int
	// surprise is what it finds after a change.
	surprise string
	// skips is a file that it cannot read.
	skips    string
	pipeline *Pipeline // the one that used it
}

var keyPattern = regexp.MustCompile(`key-[a-z0-9]{10}`)

func (s *searcher) Run(ctx context.Context, command execx.Command) (string, error) {
	if command.Name != "docker" {
		return s.tools.Run(ctx, command)
	}
	s.runs++
	mount := command.Args[slices.Index(command.Args, "--mount")+1]
	dir := strings.TrimSuffix(strings.TrimPrefix(mount, `type=bind,"source=`), `",target=/src,readonly`)
	report := []map[string]any{}
	err := filepath.WalkDir(dir, func(path string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			if entry != nil && entry.Name() == ".git" {
				return filepath.SkipDir
			}
			return err
		}
		name, _ := filepath.Rel(dir, path)
		name = "/src/" + filepath.ToSlash(name)
		if s.skips != "" && name == "/src/"+s.skips {
			_, err := command.Stderr.Write([]byte("1:00AM ERR skipping file: permission denied error=\"open: permission denied\" path=" + name + "\n"))
			return err
		}
		content, err := os.ReadFile(path)
		for i, line := range strings.Split(string(content), "\n") {
			for _, at := range keyPattern.FindAllStringIndex(line, -1) {
				off := min(i, 1)
				report = append(report, map[string]any{"RuleID": "some-key", "File": name, "StartLine": i + 1, "EndLine": i + 1, "StartColumn": at[0] + 1 + off, "EndColumn": at[1] + off})
			}
		}
		if s.runs > 2 && s.surprise != "" && strings.HasSuffix(name, ".js") {
			report = append(report, map[string]any{"RuleID": s.surprise, "File": name, "StartLine": 1, "EndLine": 1})
		}
		return err
	})
	if err != nil {
		return "", err
	}
	return "", json.NewEncoder(command.Stdout).Encode(report)
}

const (
	oldKey = "key-aaaaaaaaaa"
	newKey = "key-bbbbbbbbbb"
)

// leaky runs the pipeline on a project that had some files before, and has others
// now. Each entry names a file and a line of the first commit.
func leaky(t *testing.T, fake *searcher, before, now map[string]string, change func(*config.Config), entries ...config.Revoked) (bundle.Repository, string) {
	t.Helper()
	var commit, dir string
	got, out := runWith(t, &fake.tools, func(cfg *config.Config) {
		cfg.Scanners = config.Scanners{Gitleaks: true}
		if change != nil {
			change(cfg)
		}
	}, func(p *Pipeline) {
		fake.pipeline = p
		p.Runner, p.Scanner = fake, &scanner.Scanner{Runner: fake, Config: p.Config.Scanners}
		dir = p.CloneURL("acme/web")
		for _, files := range []map[string]string{before, now} {
			for file, text := range files {
				gittest.Write(t, dir, file, text)
			}
			if len(files) > 0 {
				gittest.Commit(t, dir)
			}
			if commit == "" {
				commit = strings.TrimSpace(gittest.Git(t, dir, "rev-parse", "HEAD"))
			}
		}
		for _, entry := range entries {
			entry.Repository = "acme/web"
			if entry.Commit == "" {
				entry.Commit = commit
			}
			p.Config.Revoked = append(p.Config.Revoked, entry)
		}
	})
	return got, out
}

func reasons(repository bundle.Repository) string {
	var all []string
	for _, left := range repository.Secrets.Left {
		all = append(all, left.File+": "+left.Reason)
	}
	return strings.Join(all, "\n")
}

func TestARevokedSecretCanComeFromTheEnvironment(t *testing.T) {
	t.Parallel()
	file := "x\nconst key = \"" + oldKey + "\"\n"
	got, out := leaky(t, &searcher{}, map[string]string{"pay.js": file}, map[string]string{"pay.js": "// new\n// lines\n" + file + "again(\"" + oldKey + "\")\n"}, nil,
		config.Revoked{Path: "pay.js", Line: 2, Variable: "PAY_KEY"})
	if got.Error != "" || len(got.Secrets.Changes) != 1 || len(got.Secrets.Left) != 0 {
		t.Fatalf("error %q, secrets %+v", got.Error, got.Secrets)
	}
	// The lines moved, and the same secret is there twice.
	if places := got.Secrets.Changes[0].Places; len(places) != 2 || places[0].Line != 4 || places[1].Line != 5 {
		t.Errorf("places = %+v", places)
	}
	// The issue still needs the secret, and nothing in the results shows it.
	if len(got.Weaknesses.Found) != 2 {
		t.Errorf("found = %+v", got.Weaknesses.Found)
	}
	err := filepath.WalkDir(out, func(path string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		content, err := os.ReadFile(path)
		if strings.Contains(string(content), oldKey) {
			t.Errorf("%s has the secret", path)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestSecretsThatStayInTheCode(t *testing.T) {
	t.Parallel()
	const old, fresh = "const key = \"" + oldKey + "\"\n", "const key = \"" + newKey + "\"\n"
	entry := config.Revoked{Path: "pay.js", Line: 1, Variable: "PAY_KEY"}
	js := func(text string) map[string]string { return map[string]string{"pay.js": text} }
	for name, tt := range map[string]struct {
		fake        *searcher
		before, now map[string]string
		change      func(*config.Config)
		entry       config.Revoked
		reason      string // empty when there is nothing to say
	}{
		"nobody has revoked it":  {before: js(old)},
		"a new one in its place": {before: js(old), now: js(fresh), entry: entry, reason: "pay.js: this secret is no longer in the file, but another one is"},
		"already gone":           {before: js(old), now: js("const key = process.env.PAY_KEY\n"), entry: entry},
		"no pull requests":       {before: js(old), entry: entry, change: func(c *config.Config) { c.Mode = config.ModeReport }},
		"excluded":               {before: js(old), entry: entry, change: func(c *config.Config) { c.ExcludePaths = []string{"*.js"} }, reason: "exclude_paths leaves this file out"},
		"another line":           {before: js(old + "\n"), entry: config.Revoked{Path: "pay.js", Line: 2, Variable: "PAY_KEY"}, reason: "there is nothing in this line"},
		"no secret":              {before: js("const key = 1\n"), entry: entry, reason: "Gitleaks does not find a secret"},
		"another commit":         {before: js(old), entry: config.Revoked{Path: "pay.js", Line: 1, Commit: strings.Repeat("a", 40), Variable: "PAY_KEY"}, reason: "git fetch"},
		"gone, and its commit":   {before: js("const key = 1\n"), entry: config.Revoked{Path: "pay.js", Line: 1, Commit: strings.Repeat("a", 40), Variable: "PAY_KEY"}},
		"a language without one": {before: map[string]string{"pay.yml": "key: \"" + oldKey + "\"\n"}, entry: config.Revoked{Path: "pay.yml", Line: 1, Variable: "PAY_KEY"}, reason: "can only do this in"},
		"a protected file":       {before: map[string]string{".github/a.js": old}, entry: config.Revoked{Path: ".github/a.js", Line: 1, Variable: "PAY_KEY"}, reason: "never changes this file"},
		"two in one line":        {before: js("pay(\"" + oldKey + "\", \"" + newKey + "\")\n"), entry: entry, reason: "several secrets in this line"},
		"also in a comment":      {before: js("const key = \"" + oldKey + "\" // " + oldKey + "\n"), entry: entry, reason: "not in a string"},
		"something new":          {fake: &searcher{surprise: "other-key"}, before: js(old), entry: entry, reason: "still finds a secret there after the change"},
		"a file nobody can read": {fake: &searcher{skips: "pay.js"}, before: js(old), entry: entry, reason: "gitleaks could not read pay.js"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fake := tt.fake
			if fake == nil {
				fake = &searcher{}
			}
			var entries []config.Revoked
			if tt.entry.Path != "" {
				entries = append(entries, tt.entry)
			}
			got, _ := leaky(t, fake, tt.before, tt.now, tt.change, entries...)
			text := reasons(got)
			if len(got.Secrets.Changes) != 0 || (tt.reason == "") != (text == "") || !strings.Contains(text, tt.reason) {
				t.Errorf("secrets %+v, want the reason %q", got.Secrets, tt.reason)
			}
			if strings.Contains(text, oldKey) || strings.Contains(text, newKey) {
				t.Error("a reason has the secret")
			}
		})
	}
}

// The rest of the run runs code of the project, and shows files to an agent. It
// gets the project as it is, and nothing of the older commit, which can hold other
// secrets.
func TestLookingForASecretLeavesNothingBehind(t *testing.T) {
	t.Parallel()
	fake := &searcher{}
	text := "const key = \"" + oldKey + "\"\n"
	leaky(t, fake, map[string]string{"pay.js": text, "old.env": newKey}, map[string]string{"old.env": ""}, nil, config.Revoked{Path: "pay.js", Line: 1, Variable: "PAY_KEY"})
	p := fake.pipeline
	url := "file://" + filepath.ToSlash(p.CloneURL("acme/web")) // so that Git does not copy everything
	p.CloneURL = func(string) string { return url }
	repo, err := gitx.Clone(t.Context(), execx.System{}, url, "", "", filepath.Join(t.TempDir(), "clone"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := p.secrets(t.Context(), p.Config.Repositories[0], repo)
	if err != nil || len(got.Changes) != 1 {
		t.Fatalf("secrets %+v, %v", got, err)
	}
	if content, err := os.ReadFile(filepath.Join(repo.Dir, "pay.js")); err != nil || string(content) != text {
		t.Errorf("pay.js = %q, %v", content, err)
	}
	if existing, err := repo.Existing(t.Context(), []string{p.Config.Revoked[0].Commit}); err != nil || len(existing) != 0 {
		t.Errorf("the checkout has the older commit: %v, %v", existing, err)
	}
}
