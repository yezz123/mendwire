package workflow

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// These say what a workflow needs, as far as its text tells. Where that is not
// clear, a person has to decide, and nothing is changed. A script in a file of its
// own can still need more, so the pull request tells people to look at those.

// harmless lists actions that work with a token that only reads the code, and
// without the key that a checkout leaves behind. They are in lower case. An action
// that is missing here is not dangerous, but nobody has looked at it.
var harmless = map[string]bool{
	"actions/checkout": true, "actions/cache": true, "actions/cache/restore": true, "actions/cache/save": true,
	"actions/upload-artifact": true, "actions/download-artifact": true,
	"actions/setup-go": true, "actions/setup-node": true, "actions/setup-python": true, "actions/setup-java": true, "actions/setup-dotnet": true,
	"astral-sh/setup-uv": true, "codecov/codecov-action": true, "denoland/setup-deno": true, "docker/build-push-action": true,
	"docker/login-action": true, "docker/metadata-action": true, "docker/setup-buildx-action": true, "docker/setup-qemu-action": true,
	"golangci/golangci-lint-action": true, "oven-sh/setup-bun": true, "pnpm/action-setup": true, "ruby/setup-ruby": true,
	"shivammathur/setup-php": true, "swatinem/rust-cache": true,
}

var (
	// takesToken finds each way to get at the workflow's token, or at all secrets.
	takesToken = regexp.MustCompile(`(?i)github\.token|GITHUB_TOKEN|GH_TOKEN|github\s*\[|\bgithub\s*[)}]|secrets\s*\[|\bsecrets\s*[)}]|ID_TOKEN|id-token|oidc|only-new-issues`)
	// asksServer finds the commands of Git that talk to a server.
	asksServer = regexp.MustCompile(`(?is)\bgit\b.*\b(?:push|pull|fetch|clone|remote|submodule|lfs|subtree)\b`)
	// publishes finds scripts that often change something on GitHub.
	publishes = regexp.MustCompile(`(?i)\bgh\b|\bhub\b|releas|publish|deploy|changeset|changelog|\bbump|attest|cosign|sigstore|gh-pages`)
)

// leavesServerAlone says why a step may need the key of an earlier checkout.
func (s step) leavesServerAlone() error {
	switch {
	case s.uses != nil:
		name, _, _ := strings.Cut(strings.ToLower(s.uses.text), "@")
		if !harmless[name] {
			return fmt.Errorf("nobody has looked at what %s needs", name)
		}
	case asksServer.MatchString(s.run):
		return errors.New("a step uses Git with a server")
	case publishes.MatchString(s.run):
		return errors.New("a step seems to publish something")
	}
	return nil
}

// onlyReads says why some jobs may need a token that can do more than reading
// the code.
func (f *file) onlyReads(affected func(job) bool) error {
	if takesToken.MatchString(strings.Join(f.lines, "\n")) {
		return errors.New("the workflow uses its token, and only a person knows what for")
	}
	if f.isCalled() {
		return errors.New("other workflows call this one, and they say what it may do")
	}
	for _, job := range f.jobs {
		if !affected(job) {
			continue
		}
		if job.uses != nil {
			return fmt.Errorf("the job %s calls another workflow, which may need more", job.name)
		}
		for _, step := range job.steps {
			if err := step.leavesServerAlone(); err != nil {
				return err
			}
		}
	}
	return nil
}

// isCalled reports whether another workflow can start this one. It can never get
// more permissions than its caller has, and fails when it asks for them.
func (f *file) isCalled() bool {
	const call = "workflow_call"
	switch events := f.values["on"].(type) {
	case string:
		return events == call
	case []any:
		return slices.Contains(events, any(call))
	case map[string]any:
		_, found := events[call]
		return found
	}
	return true // nobody knows
}
