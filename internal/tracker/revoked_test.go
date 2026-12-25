package tracker

import (
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/leak"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/publish"
	"github.com/yezz123/mendwire/internal/scanner"
)

func leaked(file string, line int, secrets bundle.Secrets) bundle.Bundle {
	found := model.Weakness{Tool: scanner.Gitleaks, Rule: "stripe-access-token", Title: "looks like a secret", File: file, Line: line, Severity: model.SeverityCritical}
	return bundle.Bundle{Repositories: []bundle.Repository{{
		Name: "acme/web", Commit: strings.Repeat("a", 40), Secrets: secrets,
		Weaknesses: scanner.Weaknesses{Checked: []string{scanner.Gitleaks}, Found: []model.Weakness{found}},
	}}}
}

// The issue has all that a person has to copy, and later what became of it.
func TestAnIssueAboutSecretsAsksWhetherTheyAreRevoked(t *testing.T) {
	t.Parallel()
	tracker, server, _ := newTracker(t)
	tracker.Config.Mode = config.ModePullRequest
	tracker.Config.Scanners.Gitleaks = true
	const ask = "Have you revoked one?"
	entry := "```yaml\nrevoked:\n  - repository: \"acme/web\"\n    path: \"src/pay.js\"\n    line: 3\n    commit: \"" + strings.Repeat("a", 40) + "\"\n    variable: STRIPE_ACCESS_TOKEN\n```\n"
	places := bundle.Secrets{Changes: []bundle.SecretChange{{File: "src/pay.js", Places: []leak.Place{{Line: 3, Column: 7}}}}}
	left := func(reason string) bundle.Secrets {
		return bundle.Secrets{Left: []leak.Left{{File: "src/pay.js", Line: 3, Commit: strings.Repeat("b", 40), Reason: reason}}}
	}
	for _, step := range []struct {
		name      string
		found     bundle.Bundle
		published []publish.Result
		has, not  []string
	}{
		{"at first", leaked("src/pay.js", 3, bundle.Secrets{}), nil, []string{ask, entry}, []string{"A pull request", "cannot take"}},
		{"with a pull request", leaked("src/pay.js", 3, places), []publish.Result{{Repository: "acme/web", Workflows: true, URL: "https://github.test/pull/2"}, {Repository: "acme/web", Secrets: true, URL: "https://github.test/pull/1"}}, []string{"[A pull request](https://github.test/pull/1) reads some of them from the environment. That does not end the leak"}, []string{ask, "pull/2"}},
		{"closed", leaked("src/pay.js", 3, places), []publish.Result{{Repository: "acme/web", Secrets: true, URL: "https://github.test/pull/1", Closed: true}}, nil, []string{ask, "pull/1"}},
		{"public", leaked("src/pay.js", 3, places), []publish.Result{{Repository: "acme/web", Secrets: true, Change: "| what | to write |\n"}}, []string{"### Read revoked secrets", "| what | to write |", "This does not end the leak"}, []string{ask}},
		{"for a person", leaked("src/pay.js", 3, left("in <a> constant")), nil, []string{"cannot take these revoked secrets", "[src/pay.js:3](https://github.com/acme/web/blob/" + strings.Repeat("b", 40) + "/src/pay.js#L3): in &lt;a&gt; constant"}, []string{ask}},
		{"another one", leaked("src/pay.js", 3, left(leak.Another)), nil, []string{ask, entry, "but another one is"}, nil},
		{"another language", leaked("config.yml", 3, bundle.Secrets{}), nil, nil, []string{ask}},
		{"a protected file", leaked(".github/a.js", 3, bundle.Secrets{}), nil, nil, []string{ask}},
	} {
		sync(t, tracker, step.found, step.published...)
		body := server.Issues[0].Body
		for _, want := range step.has {
			if !strings.Contains(body, want) {
				t.Errorf("%s: missing %q in:\n%s", step.name, want, body)
			}
		}
		for _, wrong := range step.not {
			if strings.Contains(body, wrong) {
				t.Errorf("%s: %q is in:\n%s", step.name, wrong, body)
			}
		}
	}

	tracker.Config.Mode = config.ModeReport
	sync(t, tracker, leaked("src/pay.js", 3, bundle.Secrets{}))
	if body := server.Issues[0].Body; strings.Contains(body, ask) {
		t.Errorf("Mendwire may not open pull requests, but the issue offers one:\n%s", body)
	}
}

func TestTheNameOfAVariable(t *testing.T) {
	t.Parallel()
	for rule, want := range map[string]string{
		"stripe-access-token": "STRIPE_ACCESS_TOKEN", "1password-key": "NEW_SECRET", "": "NEW_SECRET", "é`\n": "NEW_SECRET", strings.Repeat("a", 61): "NEW_SECRET", "_a: b_": "A_B",
	} {
		if got := variableFor(rule); got != want {
			t.Errorf("variableFor(%q) = %q, want %q", rule, got, want)
		}
	}
}
