package fix

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/version"
)

func pnpmInRange(r request) ([][]string, error) {
	return [][]string{pnpmUpdate(r, r.name)}, nil
}

func pnpmByVersion(r request) ([][]string, error) {
	to := pnpmVersion(r)
	if to == "" {
		return nil, fmt.Errorf("%s: %s is in use as %s, and pnpm can only set the same version for all of them", r.file, r.name, strings.Join(r.inUse, " and "))
	}
	return [][]string{pnpmUpdate(r, r.name+"@"+to)}, nil
}

func pnpmUpdate(r request, what string) []string {
	return slices.Concat([]string{"update"}, pnpmScope(r), []string{"--lockfile-only", "--ignore-scripts", what})
}

func pnpmSync(r request) ([][]string, error) {
	return [][]string{slices.Concat([]string{"install"}, pnpmScope(r), []string{"--lockfile-only", "--ignore-scripts", "--no-frozen-lockfile"})}, nil
}

// ownLockfiles is the setting of a workspace where every package has a lockfile
// of its own, as it is in pnpm-workspace.yaml and in .npmrc.
var ownLockfiles = regexp.MustCompile(`(?m)^\s*(sharedWorkspaceLockfile\s*:|shared-workspace-lockfile\s*=)\s*false\b`)

// pnpmScope tells pnpm which packages the lockfile is for. Without it, pnpm
// skips some packages of a workspace, and changes a workspace that the project
// only lies in. Outside of a workspace, --recursive would change unrelated
// projects below.
func pnpmScope(r request) []string {
	const settings = "pnpm-workspace.yaml"
	workspace := r.nearest(settings)
	switch {
	case r.has(settings):
		return []string{"--recursive"}
	case workspace == "", ownLockfiles.Match(readFile(workspace, settings)), ownLockfiles.Match(readFile(workspace, ".npmrc")):
		return nil
	}
	return []string{"--ignore-workspace"}
}

// pnpmVersion returns the version to ask for by name, or "" for none. Every
// package of a workspace that names this one gets it. So it has to be new enough
// for all of them, and no version is right for several release lines.
func pnpmVersion(r request) string {
	var wanted []string
	for _, used := range r.inUse {
		wanted = append(wanted, cmp.Or(r.fix(used), used))
	}
	if len(wanted) == 0 || slices.ContainsFunc(wanted, func(other string) bool { return !compatible(other, wanted[0]) }) {
		return ""
	}
	return slices.MaxFunc(wanted, version.Compare)
}

// compatible reports whether a range such as ^1.0.0 can allow both versions.
// Below 1.0, every minor version is a release line of its own.
func compatible(a, b string) bool {
	if version.Major(a) == "0" {
		return version.SameLine(a, b, 2)
	}
	return version.Major(a) == version.Major(b)
}
