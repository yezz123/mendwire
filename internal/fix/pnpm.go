package fix

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/inventory"
	"github.com/yezz123/mendwire/internal/version"
)

func pnpmInRange(r request) ([][]string, error) {
	return [][]string{pnpmUpdate(r, r.name)}, nil
}

// pnpmByVersion changes the version that projects ask for. What only another
// package brings along stays in the range of that package, whatever is named.
//
// Every project of a workspace that names the package gets the same version. So
// it has to be new enough for all of them, and none is right for several release
// lines.
func pnpmByVersion(r request) ([][]string, error) {
	asked := inventory.PnpmDirect(readFile(r.root, r.file), r.name)
	var wanted []string
	vulnerable := false
	for _, used := range asked {
		to := r.fix(used)
		vulnerable = vulnerable || to != ""
		wanted = append(wanted, cmp.Or(to, used))
	}
	switch {
	case !vulnerable:
		return nil, nil
	case slices.ContainsFunc(wanted, func(other string) bool { return !compatible(other, wanted[0]) }):
		return nil, fmt.Errorf("%s: %s is in use as %s, and pnpm can only set the same version for all of them", r.file, r.name, strings.Join(asked, " and "))
	}
	return [][]string{pnpmUpdate(r, r.name+"@"+slices.MaxFunc(wanted, version.Compare))}, nil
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

// compatible reports whether a range such as ^1.0.0 can allow both versions.
// Below 1.0, every minor version is a release line of its own.
func compatible(a, b string) bool {
	if version.Major(a) == "0" {
		return version.SameLine(a, b, 2)
	}
	return version.Major(a) == version.Major(b)
}
