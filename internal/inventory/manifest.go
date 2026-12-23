package inventory

import (
	"fmt"
	"path"

	"github.com/yezz123/mendwire/internal/model"
)

// lockfiles maps a manifest to the lockfiles that pin its dependencies.
var lockfiles = map[string][]string{
	"package.json":  {"package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock"},
	"composer.json": {"composer.lock"},
	"Gemfile":       {"Gemfile.lock"},
	"Cargo.toml":    {"Cargo.lock"},
	"Pipfile":       {"Pipfile.lock"},
}

// reportUnlocked adds a notice for each manifest that no lockfile belongs to.
func (r *Result) reportUnlocked(manifests []string, present map[string]bool) {
	for _, manifest := range manifests {
		if !hasLockfile(manifest, present) {
			r.Notices = append(r.Notices, model.Notice{
				Title:  "Dependencies are not locked",
				Detail: fmt.Sprintf("%s has no lockfile, so its dependencies were not checked.", manifest),
				Path:   manifest,
			})
		}
	}
}

func hasLockfile(manifest string, present map[string]bool) bool {
	names := lockfiles[path.Base(manifest)]
	for dir := path.Dir(manifest); ; dir = path.Dir(dir) {
		for _, name := range names {
			if present[path.Join(dir, name)] {
				return true
			}
		}
		if dir == "." { // workspaces keep one lockfile at the top
			return false
		}
	}
}
