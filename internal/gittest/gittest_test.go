package gittest

import (
	"path/filepath"
	"testing"
)

// Somebody can run the tests in a Git hook. They must not commit to the
// repository of that hook.
func TestAHookKeepsItsRepository(t *testing.T) {
	own := Repository(t, nil)
	before := Git(t, own, "rev-parse", "HEAD")
	t.Setenv("GIT_DIR", filepath.Join(own, ".git"))
	Repository(t, nil)
	if now := Git(t, own, "rev-parse", "HEAD"); now != before {
		t.Errorf("a test moved the branch from %s to %s", before, now)
	}
}

func TestACommitStartsNothingInTheBackground(t *testing.T) {
	t.Parallel()
	if setting := Git(t, Repository(t, nil), "config", "maintenance.auto"); setting != "false" {
		t.Errorf("maintenance.auto = %q", setting)
	}
}
