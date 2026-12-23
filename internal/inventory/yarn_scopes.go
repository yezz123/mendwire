package inventory

import (
	"net/url"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/model"
)

// yarnScopes returns the scope of each entry by its index. It follows the
// entries from the package.json of every member: what their dependencies
// reach runs with the project, and what only their development dependencies
// reach does not.
func yarnScopes(entries []yarnEntry, members []packageJSON) map[int]model.Scope {
	bySpecifier, byName := map[string][]int{}, map[string][]int{}
	for i, entry := range entries {
		for _, specifier := range entry.specifiers {
			bySpecifier[specifier] = append(bySpecifier[specifier], i)
			name, value, _ := cutSpecifier(specifier)
			byName[name] = append(byName[name], i)
			// A patched package answers the requests for the package it patches.
			if patched, ok := strings.CutPrefix(value, "patch:"); ok {
				patched, _, _ = strings.Cut(patched, "#")
				if patched, err := url.PathUnescape(patched); err == nil {
					bySpecifier[patched] = append(bySpecifier[patched], i)
				}
			}
		}
	}
	own := map[string]bool{}
	for _, member := range members {
		own[member.Name] = true
	}
	resolved := yarnResolved(members)
	// find returns the entries that answer the requests, and whether the
	// lockfile has each of them.
	find := func(specifiers []string) ([]int, bool) {
		var found []int
		all := true
		for _, specifier := range specifiers {
			name, value, _ := cutSpecifier(specifier)
			switch {
			case resolved[name] && len(byName[name]) > 0:
				// A resolution can replace the request of one package only,
				// and the lockfile does not say whose. Any version could be meant.
				found = append(found, byName[name]...)
			case len(bySpecifier[specifier]) > 0:
				found = append(found, bySpecifier[specifier]...)
			case len(bySpecifier[name+"@npm:"+value]) > 0:
				found = append(found, bySpecifier[name+"@npm:"+value]...)
			case len(byName[name]) > 0:
				// The project's resolutions replace requests, so the range
				// does not lead anywhere. Any version could be meant.
				found = append(found, byName[name]...)
			case !own[name]: // members are followed from their own package.json
				all = false
			}
		}
		return found, all
	}
	requests := func(group map[string]string) []string {
		var specifiers []string
		for name, value := range group {
			specifiers = append(specifiers, name+"@"+value)
		}
		slices.Sort(specifiers)
		return specifiers
	}
	complete := true
	var runtime, development []int
	for _, member := range members {
		found, all := find(requests(member.Dependencies))
		optional, _ := find(requests(member.OptionalDependencies)) // Yarn may leave these out
		tools, allTools := find(requests(member.DevDependencies))
		complete = complete && all && allTools
		runtime = append(append(runtime, found...), optional...)
		development = append(development, tools...)
	}
	if !complete {
		return nil
	}
	return graph[int]{func(i int) ([]int, bool) {
		entry := entries[i]
		if entry.workspace != "" {
			return nil, true // lists development dependencies too; its package.json tells them apart
		}
		found, all := find(entry.dependencies)
		optional, _ := find(entry.optional)
		found = append(found, optional...)
		for _, peer := range entry.peers { // whichever version the user of the entry brings
			found = append(found, byName[peer]...)
		}
		return found, all
	}}.scopes(runtime, development)
}

// yarnResolved returns the names of the packages that the "resolutions" of the
// members could replace. A key such as "**/a/pad" or "pad@npm:^1.0.0" names
// its package at the start or after a "/", so every name found there counts.
func yarnResolved(members []packageJSON) map[string]bool {
	resolved := map[string]bool{}
	for _, member := range members {
		for key := range member.Resolutions {
			parts := strings.Split(key, "/")
			for i, part := range parts {
				name, _, _ := cutSpecifier(part)
				resolved[name] = true
				if strings.HasPrefix(part, "@") && i+1 < len(parts) {
					name, _, _ = cutSpecifier(parts[i+1])
					resolved[part+"/"+name] = true
				}
			}
		}
	}
	return resolved
}
