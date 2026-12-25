package cli

import (
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/githubtest"
	"github.com/yezz123/mendwire/internal/gittest"
)

// searcher answers as Gitleaks, which finds one secret in one file.
type searcher struct {
	execx.System
	file, secret string
}

func (searcher) Available(string) bool { return true }

func (s searcher) Run(ctx context.Context, command execx.Command) (string, error) {
	if command.Name != "docker" {
		return execx.System{}.Run(ctx, command)
	}
	report := []any{}
	for _, arg := range command.Args {
		dir, isProject := strings.CutSuffix(strings.TrimPrefix(arg, `type=bind,"source=`), `",target=/src,readonly`)
		if !isProject {
			continue
		}
		text, err := os.ReadFile(filepath.Join(dir, s.file))
		if err != nil {
			return "", err
		}
		for i, line := range strings.Split(string(text), "\n") {
			if at := strings.Index(line, s.secret); at >= 0 {
				report = append(report, map[string]any{"RuleID": "stripe-access-token", "File": "/src/" + s.file, "StartLine": i + 1, "EndLine": i + 1, "StartColumn": at + 1, "EndColumn": at + len(s.secret)})
			}
		}
	}
	return "", json.NewEncoder(command.Stdout).Encode(report)
}

// The whole way, from a secret in the code to a draft pull request. The project
// says itself that the secret is revoked, which must not count.
func TestASecretLeavesTheCodeOnlyAfterAPersonRevokedIt(t *testing.T) {
	t.Parallel()
	const secret = "Zx81-not-a-real-secret" // gitleaks:allow
	secretWay(t, searcher{file: "pay.py", secret: secret}, secret)
}

// The columns of the real one are not where one expects them, and a new version
// can change that.
func TestRealSecretInTheCode(t *testing.T) {
	t.Parallel()
	if os.Getenv("MENDWIRE_REAL_SCANNERS") == "" {
		t.Skip("run make test-rules")
	}
	secretWay(t, execx.System{}, "sk_live_"+"4eC39HqLyjWDarjtT1zdp7dcX2b7Qm9T") // made up
}

// secretWay needs a runner that finds the secret in the third line of pay.py.
func secretWay(t *testing.T, runner execx.Runner, secret string) {
	t.Helper()
	before := "import sys\n\nconnect(\"shop\", key=\"" + secret + "\")\n"
	app := newApp(t)
	app.Runner = runner
	repositories := t.TempDir()
	app.Endpoints.Clone = repositories + "/"
	if err := os.MkdirAll(filepath.Join(repositories, "acme"), 0o750); err != nil {
		t.Fatal(err)
	}
	project := filepath.Join(repositories, "acme", "web.git")
	if err := os.Rename(gittest.Repository(t, map[string]string{"pay.py": before}), project); err != nil {
		t.Fatal(err)
	}
	commit := strings.TrimSpace(gittest.Git(t, project, "rev-parse", "HEAD"))
	gittest.Write(t, project, "mendwire.yml", "version: 1\nmode: pull-request\nscanners: {gitleaks: true}\nrepositories: [{name: acme/web}]\n"+
		"revoked: [{repository: acme/web, path: pay.py, line: 3, commit: "+commit+", variable: OWN_KEY}]\n")
	gittest.Commit(t, project)
	hub := githubtest.New(t)
	app.Endpoints.GitHub = hub.URL()

	const central = "version: 1\nmode: pull-request\nsources: {vendor: false}\nrepositories:\n  - {name: acme/web}\ntracker: {repository: acme/security}\nscanners: {gitleaks: true}\n"
	publish := func(config string) string {
		t.Helper()
		config = settings(t, config)
		results := filepath.Join(t.TempDir(), "results")
		app.Getenv = environment(map[string]string{readTokenVariable: githubtest.Token})
		text := app.do(ExitOK, "run", "--output", results, "--config", config)
		app.Getenv = environment(map[string]string{writeTokenVariable: githubtest.Token})
		text += app.do(ExitOK, "publish", "--input", results, "--config", config)

		// Nothing that leaves the program has the secret, and no file that it keeps.
		silent := map[string]any{"the output": text, "a pull request": hub.Pulls, "a branch": hub.Branches, "a commit": hub.Commits, "an issue": hub.Issues, "a comment": hub.PullComments}
		err := filepath.WalkDir(results, func(path string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() {
				return err
			}
			content, err := os.ReadFile(path)
			silent[path] = string(content)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		for name, place := range silent {
			content, err := json.Marshal(place)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(content), secret) {
				t.Errorf("%s has the secret: %s", name, content)
			}
		}
		return text
	}

	publish(central)
	if len(hub.Pulls) != 0 || len(hub.Commits) != 0 || len(hub.Issues) != 1 {
		t.Fatalf("before a person says so: %d pull requests, %d commits, %d issues", len(hub.Pulls), len(hub.Commits), len(hub.Issues))
	}

	// The person copies what the issue shows.
	entry := regexp.MustCompile("(?s)```yaml\n(revoked:\n.*?)```").FindStringSubmatch(hub.Issues[0].Body)
	if entry == nil {
		t.Fatalf("the issue has nothing to copy:\n%s", hub.Issues[0].Body)
	}
	hub.Private = false
	text := publish(strings.Replace(central, "acme/security}", "acme/security, allow_public: true}", 1) + entry[1])
	contains(t, text, "acme/web secrets: skipped", "the repository is public")
	contains(t, hub.Issues[0].Body, "### Read revoked secrets from the environment", "`os.environ[")
	if len(hub.Pulls) != 0 || len(hub.Commits) != 0 {
		t.Fatalf("in a public repository: %d pull requests, %d commits", len(hub.Pulls), len(hub.Commits))
	}

	hub.Private = true
	text = publish(central + entry[1])
	contains(t, text, "The code can read these revoked secrets from the environment", "acme/web secrets: created https://github.test/pull/1")
	if len(hub.Pulls) != 1 || !hub.Pulls[0].Draft {
		t.Fatalf("pull requests: %+v", hub.Pulls)
	}
	variable := regexp.MustCompile(`variable: (\w+)`).FindStringSubmatch(entry[1])[1]
	want := "import os\n" + strings.Replace(before, `"`+secret+`"`, `os.environ["`+variable+`"]`, 1)
	if got := hub.Commits[hub.Pulls[0].Head.SHA].Files; len(got) != 1 || got["pay.py"] != want {
		t.Errorf("files: %v", got)
	}
	contains(t, hub.Issues[0].Body, "[A pull request](https://github.test/pull/1) reads some of them from the environment")
}
