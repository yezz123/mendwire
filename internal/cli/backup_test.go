package cli

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/agent"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/trial"
)

const usesLeftPad = "require('left-pad')('x', 3)\n"

// A provider that is down costs no answer, and people hear who took over.
func TestAnotherModelAnswersWhenAProviderIsDown(t *testing.T) {
	t.Parallel()
	dir := project(t, map[string]string{"package-lock.json": lockfile("1.0.0"), "index.js": usesLeftPad})
	app := newApp(t)
	app.Runner = &fakeClaude{answer: saysAffected}
	path := settings(t, "version: 1\nproviders: [{name: local, url: 'http://127.0.0.1:1'}]\ntriage: {model: local/m, backup: [claude-sonnet-5-6]}\n")
	contains(t, app.do(ExitOK, "triage", dir, "-c", path), "\n  affected: ", "note: left-pad: local/m could not be used: ", "1 answered, 0 not answered. Cost: $0.10.")
	contains(t, app.do(ExitOK, "triage", dir, "-c", path, "--format", "json"), `"model": "claude-sonnet-5-6"`, `"replaced_models": [`)
	// Whoever names a model wants to hear that one, and no other.
	contains(t, app.do(ExitError, "triage", dir, "-c", path, "--model", "local/m"), "0 answered, 1 not answered")
}

// The code goes to every model, so only a person writes the list. A file that was only
// found in a project can name the first one, as before, and nobody else.
func TestAProjectCannotAddOtherModels(t *testing.T) {
	t.Parallel()
	dir := project(t, map[string]string{"mendwire.yml": "version: 1\n" +
		"access_checks: {enabled: true}\n" +
		"triage: {mode: watch, model: llmgateway/a, backup: [llmgateway/b], backup_when_not_sure: true, second_look: true, second_look_model: llmgateway/c}\n" +
		"team: {enabled: true, helpers_model: llmgateway/d}\n"})
	for name, tt := range map[string]struct {
		options triageOptions
		models  string
	}{
		"a file that was only found": {triageOptions{dir: dir}, "llmgateway/a"},
		"with access checks":         {triageOptions{dir: dir, access: true}, "llmgateway/a"},
		"with a team":                {triageOptions{dir: dir, team: true}, "llmgateway/a"},
		"a file that was named":      {triageOptions{dir: dir, configPath: filepath.Join(dir, "mendwire.yml")}, "llmgateway/a llmgateway/b llmgateway/c llmgateway/d"},
		"the command line":           {triageOptions{dir: dir, configPath: filepath.Join(dir, "mendwire.yml"), model: "llmgateway/e"}, "llmgateway/e"},
	} {
		cfg, _, err := tt.options.settings()
		if err != nil {
			t.Fatal(err)
		}
		var models []string
		for _, one := range forTriage(cfg) {
			models = append(models, one.model)
		}
		if got := strings.Join(models, " "); got != tt.models || cfg.Triage.BackupWhenNotSure != strings.Contains(tt.models, "b") {
			t.Errorf("%s: the code goes to %s, and unsure answers go on: %t", name, got, cfg.Triage.BackupWhenNotSure)
		}
	}
}

func TestAModelThatNeverPassedTheTestIsNamed(t *testing.T) {
	t.Parallel()
	dir := project(t, map[string]string{"package-lock.json": lockfile("1.0.0"), "index.js": usesLeftPad})
	path := settings(t, "version: 1\nmode: pull-request\ntriage: {mode: watch, model: claude-opus-5-6, backup: [claude-haiku-5-5]}\nagent: {enabled: true, model: claude-opus-5-6}\n")
	const warning = "never passed"
	app := newApp(t)
	variables := map[string]string{agent.KeyVariable: "test"}
	app.Getenv, app.Runner = environment(variables), &fakeClaude{answer: saysAffected}
	app.Tests = filepath.Join(t.TempDir(), "models.json")
	count := func(args ...string) int {
		t.Helper()
		app.Run(t.Context(), args)
		return strings.Count(app.stdout.String()+app.stderr.String(), warning)
	}
	reset := func() { app.stdout.Reset(); app.stderr.Reset() }
	ask, access := []string{"triage", dir, "-c", path}, []string{"access", "-c", path}

	if got := count(ask...); got != 2 {
		t.Errorf("triage names %d models, want 2:\n%s", got, app.stderr.String())
	}
	reset()
	if got := count(access...); got != 3 {
		t.Errorf("access names %d models, want 3:\n%s", got, app.stdout.String())
	}
	contains(t, app.stdout.String(), "ready for triage, when another model fails, but never passed a test on this computer", "mendwire models test claude-haiku-5-5")

	tested := config.Model{Provider: config.Provider{Name: config.Anthropic}, ID: "claude-opus-5-6"}
	if err := trial.Remember(app.Tests, tested, trial.Verdict{Triage: true}, time.Now()); err != nil {
		t.Fatal(err)
	}
	reset()
	if got := count(access...); got != 2 {
		t.Errorf("after it passed triage, access names %d, want the backup and the repairs:\n%s", got, app.stdout.String())
	}
	reset()
	if got := count("triage", dir); got != 0 {
		t.Errorf("a warning about the usual model:\n%s", app.stderr.String())
	}
	variables["CI"] = "true" // each machine is new there
	reset()
	if got := count(ask...); got != 0 {
		t.Errorf("a warning in CI:\n%s", app.stderr.String())
	}
}
