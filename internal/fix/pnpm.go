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
	return pnpmCommand(r, "update", r.name)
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
	return pnpmCommand(r, "update", r.name+"@"+slices.MaxFunc(wanted, version.Compare))
}

func pnpmSync(r request) ([][]string, error) {
	return pnpmCommand(r, "install", "--no-frozen-lockfile")
}

func pnpmCommand(r request, name, last string) ([][]string, error) {
	scope, err := pnpmScope(r)
	if err != nil {
		return nil, err
	}
	return [][]string{slices.Concat([]string{name}, scope, []string{"--lockfile-only", "--ignore-scripts", last})}, nil
}

var (
	// ownLockfiles is the setting of a workspace where every package has a
	// lockfile of its own, as it is in pnpm-workspace.yaml and in .npmrc.
	ownLockfiles = regexp.MustCompile(`(?m)^\s*(sharedWorkspaceLockfile\s*:|shared-workspace-lockfile\s*=)\s*false\b`)
	// settingsComment is a comment in one of these files.
	settingsComment = regexp.MustCompile(`(?m)^\s*[#;].*|\s#.*`)
	// address ends where YAML goes on behind it.
	address = regexp.MustCompile(`https?://[^\s"',}]+`)
)

// pnpmScope tells pnpm which packages the lockfile is for. Without it, pnpm
// skips some packages of a workspace, and changes a workspace that the project
// only lies in. Outside of a workspace, --recursive would change unrelated
// projects below.
func pnpmScope(r request) ([]string, error) {
	const workspaceFile, npmrc = "pnpm-workspace.yaml", ".npmrc"
	if r.has(workspaceFile) {
		return []string{"--recursive"}, nil
	}
	workspace := r.nearest(workspaceFile)
	settings := string(readFile(workspace, workspaceFile)) + "\n" + string(readFile(workspace, npmrc))
	if workspace == "" || ownLockfiles.MatchString(settings) {
		return nil, nil
	}
	// With --ignore-workspace, pnpm leaves out these settings too. It would ask
	// the public registry for private packages, where anybody can take a name.
	own := registries(string(readFile(r.folder(), npmrc)))
	if slices.ContainsFunc(registries(settings), func(above string) bool { return !slices.Contains(own, above) }) {
		return nil, fmt.Errorf("%s: pnpm does not use the settings of the workspace above for this project, so name its registries in a .npmrc next to the lockfile", r.file)
	}
	return []string{"--ignore-workspace"}, nil
}

// registries lists the addresses in the settings of pnpm, except for that of the
// public registry.
func registries(settings string) []string {
	var found []string
	for _, match := range address.FindAllString(settingsComment.ReplaceAllString(settings, ""), -1) {
		match = strings.TrimRight(match, "/:") // an address can be a key in YAML
		if match != "https://registry.npmjs.org" {
			found = append(found, match)
		}
	}
	return found
}

// compatible reports whether a range such as ^1.0.0 can allow both versions.
// Below 1.0, every minor version is a release line of its own.
func compatible(a, b string) bool {
	if version.Major(a) == "0" {
		return version.SameLine(a, b, 2)
	}
	return version.Major(a) == version.Major(b)
}
