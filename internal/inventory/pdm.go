package inventory

import (
	"maps"
	"regexp"
	"slices"
)

var requirementName = regexp.MustCompile(`^\s*([A-Za-z0-9][A-Za-z0-9._-]*)`)

// PDMGroup returns the group in a pyproject.toml that asks for a package, which
// "pdm update" has to know. It is empty when the project itself asks for the
// package, or when only other packages bring it along. PDM refuses a group that
// is not in the lockfile, so that one does not count.
func PDMGroup(manifest, lockfile []byte, name string) string {
	type groups map[string][]any // a group can include others, with a table in place of a text
	var project struct {
		Project struct {
			Dependencies []any  `toml:"dependencies"`
			Optional     groups `toml:"optional-dependencies"`
		} `toml:"project"`
		Groups groups `toml:"dependency-groups"`
		Tool   struct {
			PDM struct {
				Groups groups `toml:"dev-dependencies"`
			} `toml:"pdm"`
		} `toml:"tool"`
	}
	var lock struct {
		Metadata struct {
			Groups []string `toml:"groups"`
		} `toml:"metadata"`
	}
	if decodeTOML(manifest, &project) != nil || decodeTOML(lockfile, &lock) != nil {
		return "" // the scan reports the lockfile, and PDM the other one
	}
	locked := lock.Metadata.Groups // none is named in the files of older versions
	asks := func(entry any) bool {
		text, _ := entry.(string)
		match := requirementName.FindStringSubmatch(text)
		return match != nil && normalizePython(match[1]) == normalizePython(name)
	}
	if slices.ContainsFunc(project.Project.Dependencies, asks) {
		return ""
	}
	for _, all := range []groups{project.Project.Optional, project.Groups, project.Tool.PDM.Groups} {
		for _, group := range slices.Sorted(maps.Keys(all)) {
			if slices.ContainsFunc(all[group], asks) && (len(locked) == 0 || hasGroup(locked, group)) {
				return group
			}
		}
	}
	return ""
}
