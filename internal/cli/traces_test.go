package cli

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/agent"
	"github.com/yezz123/mendwire/internal/traces/tracestest"
)

func TestAPersonSeesTheStepsOfACommand(t *testing.T) {
	t.Parallel()
	dir := project(t, map[string]string{"package-lock.json": lockfile("1.0.0"), "index.js": "require('left-pad')('x', 3)\n"})
	config := filepath.Join(project(t, map[string]string{"north.yml": "version: 1\nsources: {vendor: false}\nrepositories: [{name: acme/web}, {name: acme/api}]\ntriage: {second_look: true}\n"}), "north.yml")
	service := tracestest.Start(t)
	run := func(repositories string, args ...string) string {
		t.Helper()
		app := newApp(t)
		app.Runner, app.Getenv = &fakeClaude{answer: saysAffected}, service.Getenv(repositories)
		return app.do(ExitOK, append([]string{"triage", dir, "-c", config}, args...)...)
	}
	// Nothing leaves without the name of a repository that is in the list.
	contains(t, run("acme/web"), "no steps were sent")
	contains(t, run("acme/web", "--repository", "acme/api"), "no steps were sent")
	if text := run("", "--repository", "acme/web"); strings.Contains(text, "steps") || service.Requests() > 0 {
		t.Errorf("something was sent, although nobody wants it:\n%s", text)
	}
	contains(t, run("acme/web", "--repository", "acme/web"), "the steps of the agents were sent to 127.0.0.1:")
	if want := "question: left-pad\n  triage-vulnerability: left-pad\n    lead\n  Mendwire checks CVE-2026-1\n" +
		"  second-look: left-pad\n    lead\n  Mendwire checks the doubt about CVE-2026-1\n"; service.Tree() != want {
		t.Errorf("the service shows\n%s", service.Tree())
	}
}

// Whoever wrote the file mendwire.yml of a project does not decide what leaves the
// computer, and a mistake in the environment stops no work.
func TestAMistakeInTheEnvironmentStopsNothing(t *testing.T) {
	t.Parallel()
	app := newApp(t)
	app.Runner = &fakeClaude{answer: saysAffected}
	app.Getenv = environment(map[string]string{"MENDWIRE_TRACES": "acme/web"})
	dir := project(t, map[string]string{"package-lock.json": lockfile("1.0.0"), "index.js": "require('left-pad')('x', 3)\n"})
	contains(t, app.do(ExitOK, "triage", dir), "the steps of the agents are not sent: OTEL_EXPORTER_OTLP_ENDPOINT has to be", "CVE-2026-1")
}

func TestAPersonSeesTheStepsOfARunThatSomebodyStopped(t *testing.T) {
	t.Parallel()
	app, claude, service := newApp(t), &fakeClaude{answer: saysAffected}, tracestest.Start(t)
	app.Runner, app.Endpoints.Clone = claude, origin(t)+"/"
	seen := service.Getenv("acme/web")
	app.Getenv = func(name string) string {
		if name == agent.KeyVariable {
			return "test"
		}
		return seen(name)
	}
	ctx, stop := context.WithCancel(t.Context())
	claude.answered = stop
	config := settings(t, "version: 1\nsources: {vendor: false}\nrepositories:\n  - name: acme/web\ntracker: {repository: acme/security}\ntriage: {mode: suggest}\n")
	if code := app.Run(ctx, []string{"run", "-c", config, "-o", t.TempDir()}); code != ExitError {
		t.Errorf("exit %d", code)
	}
	if !strings.HasPrefix(service.Tree(), "question: left-pad\n  triage-vulnerability: left-pad\n") || !strings.Contains(app.stderr.String(), "were sent to 127.0.0.1:") {
		t.Errorf("the service shows\n%s\n%s", service.Tree(), app.stderr.String())
	}
}
