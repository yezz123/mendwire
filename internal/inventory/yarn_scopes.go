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
	index := newYarnIndex(entries, members)
	complete := true
	var runtime, development []int
	for _, member := range members {
		found, all := index.find(yarnRequests(member.Dependencies))
		optional, _ := index.find(yarnRequests(member.OptionalDependencies)) // Yarn may leave these out
		tools, allTools := index.find(yarnRequests(member.DevDependencies))
		complete = complete && all && allTools
		runtime = append(append(runtime, found...), optional...)
		development = append(development, tools...)
	}
	if !complete {
		return nil
	}
	return graph[int]{func(i int) ([]int, bool) { return index.needs(entries[i]) }}.scopes(runtime, development)
}

// yarnRequests writes a group of dependencies as "name@range".
func yarnRequests(group map[string]string) []string {
	var requests []string
	for name, value := range group {
		requests = append(requests, name+"@"+value)
	}
	slices.Sort(requests)
	return requests
}

// yarnIndex finds the entries of a yarn.lock that answer a request.
type yarnIndex struct {
	bySpecifier map[string][]int
	byName      map[string][]int
	own         map[string]bool // names of the project's own packages
	resolved    map[string]bool // names of packages that a resolution could replace
}

func newYarnIndex(entries []yarnEntry, members []packageJSON) yarnIndex {
	index := yarnIndex{
		bySpecifier: map[string][]int{},
		byName:      map[string][]int{},
		own:         map[string]bool{},
		resolved:    yarnResolved(members),
	}
	for i, entry := range entries {
		for _, specifier := range entry.specifiers {
			index.bySpecifier[specifier] = append(index.bySpecifier[specifier], i)
			name, value, _ := cutSpecifier(specifier)
			index.byName[name] = append(index.byName[name], i)
			// A patched package answers the requests for the package it patches.
			if patched, ok := strings.CutPrefix(value, "patch:"); ok {
				patched, _, _ = strings.Cut(patched, "#")
				if patched, err := url.PathUnescape(patched); err == nil {
					index.bySpecifier[patched] = append(index.bySpecifier[patched], i)
				}
			}
		}
	}
	for _, member := range members {
		index.own[member.Name] = true
	}
	return index
}

// find returns the entries that answer the requests, and whether the lockfile
// has each of them.
func (x yarnIndex) find(requests []string) ([]int, bool) {
	var found []int
	all := true
	for _, request := range requests {
		name, value, _ := cutSpecifier(request)
		switch {
		case x.resolved[name] && len(x.byName[name]) > 0:
			// A resolution can replace the request of one package only, and
			// the lockfile does not say whose. Any version could be meant.
			found = append(found, x.byName[name]...)
		case len(x.bySpecifier[request]) > 0:
			found = append(found, x.bySpecifier[request]...)
		case len(x.bySpecifier[name+"@npm:"+value]) > 0:
			found = append(found, x.bySpecifier[name+"@npm:"+value]...)
		case len(x.byName[name]) > 0:
			// The project's resolutions replace requests, so the range does
			// not lead anywhere. Any version could be meant.
			found = append(found, x.byName[name]...)
		case !x.own[name]: // members are followed from their own package.json
			all = false
		}
	}
	return found, all
}

// needs returns the entries that an entry depends on, and whether the lockfile
// has each of them.
func (x yarnIndex) needs(entry yarnEntry) ([]int, bool) {
	if entry.workspace != "" {
		return nil, true // lists development dependencies too; its package.json tells them apart
	}
	found, all := x.find(entry.dependencies)
	optional, _ := x.find(entry.optional)
	found = append(found, optional...)
	for _, peer := range entry.peers { // whichever version the user of the entry brings
		found = append(found, x.byName[peer]...)
	}
	return found, all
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
