package publish

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/gittest"
	"github.com/yezz123/mendwire/internal/leak"
)

const (
	payFile  = "src/pay.js"
	oldKey   = "Zx81-not-a-real-secret" // gitleaks:allow
	otherKey = "Qy92-not-a-real-secret" // gitleaks:allow
	payCode  = "const key = \"" + oldKey + "\"\nconst two = \"" + otherKey + "\"\n"
)

// vault is a scenario with secrets in the code. A person has revoked the first one.
type vault struct {
	*scenario
	log bytes.Buffer
}

func newVault(t *testing.T) *vault {
	t.Helper()
	v := &vault{scenario: newScenario(t)}
	v.publisher.Log = slog.New(slog.NewTextHandler(&v.log, nil))
	v.publisher.Config.Scanners = config.Scanners{Gitleaks: true}
	v.write(payCode)
	v.revoke(1, "PAY_KEY")
	return v
}

func (v *vault) write(text string) {
	v.t.Helper()
	gittest.Write(v.t, v.origin, payFile, text)
	gittest.Commit(v.t, v.origin)
}

// revoke is what a person writes into the central configuration about a line.
func (v *vault) revoke(line int, variable string) {
	v.t.Helper()
	commit := strings.TrimSpace(gittest.Git(v.t, v.origin, "rev-parse", "HEAD"))
	v.publisher.Config.Revoked = append(v.publisher.Config.Revoked, config.Revoked{Repository: "acme/web", Path: payFile, Line: line, Commit: commit, Variable: variable})
}

// change is what a run says about the strings in some lines.
func (v *vault) change(lines ...int) bundle.SecretChange {
	v.t.Helper()
	content, err := leak.Read(v.origin, payFile)
	if err != nil {
		v.t.Fatal(err)
	}
	made := bundle.SecretChange{File: payFile}
	var changes []leak.Change
	for _, line := range lines {
		place := leak.Place{Line: line, Column: 13}
		made.Places = append(made.Places, place)
		changes = append(changes, leak.Change{Place: place, Variable: []string{"PAY_KEY", "TWO_KEY"}[min(line-1, 1)]})
	}
	changed, err := leak.Replace(payFile, content, changes)
	if err != nil {
		v.t.Fatal(err)
	}
	made.After = leak.Sum(changed)
	return made
}

func (v *vault) replaceAt(started time.Time, changes ...bundle.SecretChange) Result {
	v.t.Helper()
	results, err := v.publisher.ReplaceSecrets(context.Background(), bundle.Bundle{StartedAt: started, Repositories: []bundle.Repository{
		{Name: "acme/web", Secrets: bundle.Secrets{Changes: changes}},
	}})
	if err != nil || len(results) != 1 {
		v.t.Fatalf("results %+v, %v", results, err)
	}
	v.quiet(results)
	return results[0]
}

func (v *vault) replace(changes ...bundle.SecretChange) Result {
	v.t.Helper()
	return v.replaceAt(time.Time{}, changes...)
}

// quiet looks for the secrets everywhere that Mendwire writes to, apart from the
// files of a commit, which have the one that nobody revoked.
func (v *vault) quiet(results []Result) {
	v.t.Helper()
	places := map[string]any{"the log": v.log.String(), "a result": results, "a pull request": v.server.Pulls, "a branch": v.server.Branches, "a comment": v.server.PullComments}
	for head, commit := range v.server.Commits {
		places["the message of "+head] = commit.Message
		if strings.Contains(commit.Files[payFile], oldKey) {
			v.t.Error("a commit has the revoked secret")
		}
	}
	for name, place := range places {
		text, err := json.Marshal(place)
		if err != nil {
			v.t.Fatal(err)
		}
		if bytes.Contains(text, []byte(oldKey)) || bytes.Contains(text, []byte(otherKey)) {
			v.t.Errorf("%s has a secret: %s", name, text)
		}
	}
}

func TestSecretPullRequestLifecycle(t *testing.T) {
	t.Parallel()
	v := newVault(t)
	server := v.server

	result := v.replace(v.change(1))
	v.want(result, StatusCreated, "")
	pull := server.Pulls[0]
	if !pull.Draft || pull.Head.Ref != "mendwire/secrets" || pull.Title != "[mendwire] Read 1 revoked secret from the environment" || result.URL != pull.URL || !result.Secrets || result.Change != "" {
		t.Errorf("pull request %+v, result %+v", pull, result)
	}
	if !strings.HasPrefix(pull.Body, "**This does not end the leak.**") {
		t.Errorf("the text starts with something else:\n%s", pull.Body)
	}
	for _, want := range []string{"[src/pay.js:1](https://github.com/acme/web/blob/", "`process.env.PAY_KEY`", "revoke it before you do anything else", "without an error when a variable is missing", "A browser has no such variables", "never merges"} {
		if !strings.Contains(pull.Body, want) {
			t.Errorf("missing %q in:\n%s", want, pull.Body)
		}
	}
	if strings.Contains(pull.Body, "Python") {
		t.Errorf("a language that is not there:\n%s", pull.Body)
	}
	made := server.Commits[pull.Head.SHA]
	if want := strings.Replace(payCode, `"`+oldKey+`"`, "process.env.PAY_KEY", 1); len(made.Files) != 1 || made.Files[payFile] != want || strings.Contains(made.Message, "pay.js") {
		t.Errorf("commit = %+v", made)
	}

	writes := server.Writes
	v.want(v.replace(v.change(1)), StatusUnchanged, "")
	if server.Writes != writes {
		t.Error("the same change wrote something")
	}

	// A person revokes the second one too. The next version needs another look.
	v.revoke(2, "TWO_KEY")
	pull.Draft = false
	v.want(v.replace(v.change(1, 2)), StatusUpdated, "")
	if len(server.Pulls) != 1 || !pull.Draft || !strings.Contains(pull.Title, "2 revoked secrets") {
		t.Errorf("pull request = %+v", pull)
	}

	pull.State = "closed"
	v.want(v.replace(v.change(1, 2)), StatusSkipped, "was closed")
	v.want(v.replace(v.change(1)), StatusSkipped, "was closed")
}

// A closed pull request is an answer about its own secrets. The same one in another
// line is nothing new, but another one is, also with the same variable.
func TestAnotherSecretAfterAClosedPullRequest(t *testing.T) {
	t.Parallel()
	v := newVault(t)
	v.want(v.replace(v.change(1)), StatusCreated, "")
	v.server.Pulls[0].State = "closed"

	v.write("// one more line\n" + payCode)
	moved := v.change(2)
	moved.After = leak.Sum([]byte("// one more line\n" + strings.Replace(payCode, `"`+oldKey+`"`, "process.env.PAY_KEY", 1)))
	v.want(v.replace(moved), StatusSkipped, "was closed")

	v.write("const key = \"" + otherKey + "\"\n")
	v.revoke(1, "PAY_KEY")
	v.want(v.replace(v.change(1)), StatusCreated, "")
	if len(v.server.Pulls) != 2 {
		t.Errorf("%d pull requests", len(v.server.Pulls))
	}
}

// The publisher cannot tell which text of a line is the secret, so a person looks.
func TestALineWithMoreTextsNeedsALook(t *testing.T) {
	t.Parallel()
	const note = "has more than one text"
	v := newVault(t)
	v.want(v.replace(v.change(1)), StatusCreated, "")
	if strings.Contains(v.server.Pulls[0].Body, note) {
		t.Errorf("there is only one text:\n%s", v.server.Pulls[0].Body)
	}
	v = newVault(t)
	v.write("const key = \"" + oldKey + "\", mode = \"live\"\n")
	v.publisher.Config.Revoked = nil
	v.revoke(1, "PAY_KEY")
	v.want(v.replace(v.change(1)), StatusCreated, "")
	if !strings.Contains(v.server.Pulls[0].Body, note) {
		t.Errorf("nothing about the other text:\n%s", v.server.Pulls[0].Body)
	}
}

func TestASecretInAPublicRepositoryGetsNoPullRequest(t *testing.T) {
	t.Parallel()
	for name, prepare := range map[string]func(v *vault){
		"public": func(v *vault) { v.server.Private = false },
		"nobody knows": func(v *vault) {
			v.server.Refuse = func(r *http.Request) bool { return r.URL.Path == "/repos/acme/web" }
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			v := newVault(t)
			prepare(v)
			v.publisher.Config.Tracker.Repository = "acme/security"
			result := v.replace(v.change(1))
			v.want(result, StatusSkipped, "the tracking issue says what to write")
			if v.server.Writes != 0 || !strings.Contains(result.Change, "`process.env.PAY_KEY`") {
				t.Errorf("%d changes on GitHub, result %+v", v.server.Writes, result)
			}
		})
	}
}

// The run job runs code of strangers, so all of this could come from them.
func TestAForgedBundleReplacesNoOtherText(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		forge  func(v *vault) bundle.SecretChange
		status Status
		reason string
	}{
		"a secret that nobody revoked": {func(v *vault) bundle.SecretChange { return v.change(2) }, StatusFailed, "line 2 has another text than the one"},
		"one more":                     {func(v *vault) bundle.SecretChange { return v.change(1, 2) }, StatusFailed, "line 2 has another text than the one"},
		"a new secret in its place": {func(v *vault) bundle.SecretChange {
			v.write(strings.Replace(payCode, oldKey, "Mn37-not-a-real-secret", 1)) // gitleaks:allow
			return v.change(1)
		}, StatusFailed, "line 1 has another text than the one"},
		"another text around it": {func(v *vault) bundle.SecretChange {
			change := v.change(1)
			v.write(payCode + "// more\n")
			return change
		}, StatusFailed, "changed since the run"},
		"a piece of the line": {func(v *vault) bundle.SecretChange {
			v.write("const key = process.env.PAY_KEY\nconst two = \"Zx81\"\n")
			change := v.change(2)
			change.After = leak.Sum([]byte("const key = process.env.PAY_KEY\nconst two = process.env.PAY_KEY\n"))
			return change
		}, StatusFailed, "line 2 has another text than the one"},
		"no string": {func(v *vault) bundle.SecretChange {
			change := v.change(1)
			change.Places[0].Column = 1
			return change
		}, StatusFailed, "no string"},
		"another file": {func(v *vault) bundle.SecretChange {
			change := v.change(1)
			change.File = "package.json"
			return change
		}, StatusSkipped, "leaves these problems out"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			v := newVault(t)
			v.want(v.replace(tt.forge(v)), tt.status, tt.reason)
			if v.server.Writes != 0 {
				t.Errorf("%d changes on GitHub", v.server.Writes)
			}
		})
	}
}

// The publisher asks its own configuration, whatever the bundle says.
func TestSecretsNeedTheWordOfAPerson(t *testing.T) {
	t.Parallel()
	for name, forbid := range map[string]func(*config.Config){
		"nobody":   func(c *config.Config) { c.Revoked = nil },
		"others":   func(c *config.Config) { c.Revoked[0].Repository = "acme/api" },
		"no tool":  func(c *config.Config) { c.Scanners.Gitleaks = false },
		"report":   func(c *config.Config) { c.Mode = config.ModeReport },
		"excluded": func(c *config.Config) { c.ExcludePaths = []string{"src/**"} },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			v := newVault(t)
			change := v.change(1)
			forbid(&v.publisher.Config)
			v.want(v.replace(change), StatusSkipped, "leaves these problems out")
			if v.server.Writes != 0 {
				t.Errorf("%d changes on GitHub", v.server.Writes)
			}
		})
	}

	v := newVault(t)
	_, err := v.publisher.ReplaceSecrets(context.Background(), bundle.Bundle{Repositories: []bundle.Repository{{Name: "acme/other", Secrets: bundle.Secrets{Changes: []bundle.SecretChange{v.change(1)}}}}})
	if err == nil || v.server.Writes != 0 {
		t.Errorf("error %v, %d changes on GitHub", err, v.server.Writes)
	}
}

// One of these files could run in the publisher or on GitHub.
func TestAProtectedFileKeepsItsSecret(t *testing.T) {
	t.Parallel()
	v := newVault(t)
	const file = ".github/scripts/pay.js"
	gittest.Write(t, v.origin, file, payCode)
	gittest.Commit(t, v.origin)
	v.revoke(1, "PAY_KEY")
	v.publisher.Config.Revoked[1].Path = file
	change := v.change(1)
	change.File = file
	result := v.replace(change)
	if result.Status != StatusFailed || v.server.Writes != 0 {
		t.Errorf("result %+v, %d changes on GitHub", result, v.server.Writes)
	}
}
